// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package networkpolicyenforcer

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	kl "github.com/kubearmor/KubeArmor/KubeArmor/common"
	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	fd "github.com/kubearmor/KubeArmor/KubeArmor/feeder"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"

	"github.com/florianl/go-nflog/v2"
	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ============================= //
// == Network Policy Enforcer == //
// ============================= //

// NetworkRule Structure
type NetworkRule struct { // represents a single nftables rule entry
	TableFamily string // ip or ip6
	Chain       string // INPUT or OUTPUT
	RuleContent string
}

// QuotaObj Structure
type QuotaObj struct {
	Name  string
	Limit string // pre-formatted nft quota string, e.g. "500 mbytes"
}

// NetworkPolicyEnforcer Structure
type NetworkPolicyEnforcer struct {
	// logs
	Logger *fd.Feeder

	// rules
	Rules     []NetworkRule
	RulesLock *sync.RWMutex

	// lasting netlink connection used to program nftables (guarded by RulesLock)
	nftConn *nftables.Conn

	cancelNflog context.CancelFunc

	ticker     *time.Ticker
	tickerDone chan bool

	// Rate Limiting Cache
	// Key: string (Flow Hash), Value: time.Time (Last Seen)
	LogCache sync.Map

	// Quotas
	QuotaTimers map[string]*time.Ticker
	QuotaCancel map[string]context.CancelFunc
	PodIPs      map[string]string
	QuotasLock  *sync.Mutex

	// Endpoints
	EndPoints     map[string]tp.EndPoint
	EndPointsLock *sync.RWMutex

	ActiveRules  []NetworkRule
	ActiveQuotas []QuotaObj
	// ActiveChainPolicy is the base chain policy (accept/drop) of the last successful apply
	ActiveChainPolicy string
	Initialized       bool

	// Quota Log Silencer
	// Key: "<podIP>-<logPrefix>", Value: struct{}{}
	// Prevents repeated alerts within the same quota window.
	QuotaSilencer sync.Map
}

// NewNetworkPolicyEnforcer Function
func NewNetworkPolicyEnforcer(logger *fd.Feeder) (*NetworkPolicyEnforcer, error) {

	// Check if running as root (UID 0)
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf("requires root privileges")
	}

	// Open a lasting netlink connection to nftables, closed in DestroyNetworkPolicyEnforcer
	nftConn, err := newNFTConn()
	if err != nil {
		return nil, fmt.Errorf("failed to open nftables connection: %w", err)
	}

	ne := &NetworkPolicyEnforcer{}

	ne.Logger = logger
	ne.nftConn = nftConn

	ne.Rules = []NetworkRule{}
	ne.RulesLock = &sync.RWMutex{}
	ne.QuotaTimers = make(map[string]*time.Ticker)
	ne.QuotaCancel = make(map[string]context.CancelFunc)
	ne.PodIPs = make(map[string]string)
	ne.QuotasLock = &sync.Mutex{}

	ne.EndPoints = make(map[string]tp.EndPoint)
	ne.EndPointsLock = new(sync.RWMutex)

	ne.ActiveRules = []NetworkRule{}
	ne.ActiveQuotas = []QuotaObj{}
	ne.Initialized = false

	ne.ticker = time.NewTicker(1 * time.Minute)
	ne.tickerDone = make(chan bool, 1)

	// Start Cache Cleanup Routine (runs every 1 minute)
	go func() {
		for {
			select {
			case <-ne.tickerDone:
				return
			case t := <-ne.ticker.C:
				ne.LogCache.Range(func(key, value interface{}) bool {
					lastSeen := value.(time.Time)
					// If log is older than 1 minute, delete it from cache
					if t.Sub(lastSeen) > 1*time.Minute {
						ne.LogCache.Delete(key)
					}
					return true
				})
			}
		}
	}()

	go ne.monitorLoggedPackets()

	ne.UpdateNetworkSecurityPolicies([]tp.NetworkSecurityPolicy{}, []tp.EndPoint{}, map[string]tp.Container{})

	return ne, nil
}

// nftSockBufSize is the netlink socket buffer size for nftables. The whole ruleset
// is sent as one batch and the kernel queues an ack per message, so the default
// buffers overflow with a few hundred rules (nft raises them the same way).
const nftSockBufSize = 64 << 20

// newNFTConn opens a lasting nftables connection with enlarged socket buffers
func newNFTConn() (*nftables.Conn, error) {
	return nftables.New(nftables.AsLasting(), nftables.WithSockOptions(func(c *netlink.Conn) error {
		rc, err := c.SyscallConn()
		if err != nil {
			return err
		}
		// best effort: *FORCE bypasses net.core.{w,r}mem_max but needs CAP_NET_ADMIN,
		// otherwise fall back to the regular (capped) options
		return rc.Control(func(fd uintptr) {
			for _, opt := range [][2]int{{unix.SO_SNDBUFFORCE, unix.SO_SNDBUF}, {unix.SO_RCVBUFFORCE, unix.SO_RCVBUF}} {
				if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, opt[0], nftSockBufSize) != nil {
					_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, opt[1], nftSockBufSize)
				}
			}
		})
	}))
}

func getProtocolName(p uint8) string {
	switch p {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 58:
		return "ICMPv6"
	case 132:
		return "SCTP"
	default:
		// Fallback for less common protocols
		return fmt.Sprintf("Proto-%d", p)
	}
}

type packetInfo struct {
	srcIP    string
	dstIP    string
	srcPort  uint16
	dstPort  uint16
	protocol uint8
}

func parsePacket(payload []byte, parser4, parser6 *gopacket.DecodingLayerParser, ip4 *layers.IPv4, ip6 *layers.IPv6, tcp *layers.TCP, udp *layers.UDP, sctp *layers.SCTP) packetInfo {
	var info packetInfo
	if len(payload) < 20 {
		return info
	}

	decoded := []gopacket.LayerType{}
	version := payload[0] >> 4
	if version == 4 {
		_ = parser4.DecodeLayers(payload, &decoded)
	} else if version == 6 {
		_ = parser6.DecodeLayers(payload, &decoded)
	}

	for _, layerType := range decoded {
		switch layerType {
		case layers.LayerTypeIPv4:
			info.srcIP = ip4.SrcIP.String()
			info.dstIP = ip4.DstIP.String()
			info.protocol = uint8(ip4.Protocol)
		case layers.LayerTypeIPv6:
			info.srcIP = ip6.SrcIP.String()
			info.dstIP = ip6.DstIP.String()
			info.protocol = uint8(ip6.NextHeader)
		case layers.LayerTypeTCP:
			info.srcPort = uint16(tcp.SrcPort)
			info.dstPort = uint16(tcp.DstPort)
		case layers.LayerTypeUDP:
			info.srcPort = uint16(udp.SrcPort)
			info.dstPort = uint16(udp.DstPort)
		case layers.LayerTypeSCTP:
			info.srcPort = uint16(sctp.SrcPort)
			info.dstPort = uint16(sctp.DstPort)
		}
	}
	return info
}

func (ne *NetworkPolicyEnforcer) buildKubeArmorLog(info packetInfo, prefix string, parts []string) tp.Log {
	log := tp.Log{}
	timestamp, updatedTime := kl.GetDateTimeNow()

	log.Timestamp = timestamp
	log.UpdatedTime = updatedTime
	log.Operation = "NetworkFirewall"
	log.Resource = prefix

	quotaLevel := ""
	quotaLimit := ""
	if len(parts) > 3 {
		val := parts[3]
		if val == "pod" || val == "policy" || val == "host" {
			quotaLevel = val
			if len(parts) > 4 {
				quotaLimit = parts[4]
			}
		}
	}

	if quotaLimit != "" {
		log.Data = fmt.Sprintf("SourceIP=%s SourcePort=%d DestinationIP=%s DestinationPort=%d Protocol=%s QuotaLevel=%s QuotaLimit=%s", info.srcIP, info.srcPort, info.dstIP, info.dstPort, getProtocolName(info.protocol), quotaLevel, quotaLimit)
	} else {
		log.Data = fmt.Sprintf("SourceIP=%s SourcePort=%d DestinationIP=%s DestinationPort=%d Protocol=%s", info.srcIP, info.srcPort, info.dstIP, info.dstPort, getProtocolName(info.protocol))
	}

	action := "Audit"
	if len(parts) > 2 {
		action = parts[2]
	} else if strings.Contains(prefix, "Block") {
		action = "Block"
	}

	log.Action = action
	if action != "Block" {
		log.Result = "Passed"
	} else {
		log.Result = "Permission denied"
	}

	log.Enforcer = "NetworkPolicyEnforcer"

	policyName := ""
	if len(parts) > 0 {
		policyName = parts[0]
	}
	isNamedPolicy := policyName != "" && policyName != "Default" && policyName != "Host"

	if isNamedPolicy {
		log.Type = "MatchedPolicy"
		log.PolicyName = policyName
	} else if policyName == "Host" {
		log.Type = "MatchedHostPolicy"
	} else {
		log.Type = "SystemLog"
	}

	// Determine targetIP for pod metadata mapping
	var targetIP, direction string
	if len(parts) > 1 {
		direction = parts[1]
	}
	if direction == "Egress" || direction == "OUTPUT" {
		targetIP = info.srcIP
	} else if direction == "Ingress" || direction == "INPUT" {
		targetIP = info.dstIP
	}

	// KubeArmor appends 'pod', 'policy', 'host' or 'node' at parts[3].
	// 'node' (host rule on forwarded traffic) also maps the pod, so the alert shows which pod it was.
	isPodPolicy := false
	if len(parts) > 3 && (parts[3] == "pod" || parts[3] == "policy" || parts[3] == "node") {
		isPodPolicy = true
	}

	// Attach Kubernetes Pod metadata ONLY for Pod policies or System logs.
	// We do not map container metadata for Host policies.
	if targetIP != "" && (isPodPolicy || !isNamedPolicy) {
		ne.EndPointsLock.RLock()
		if ep, ok := ne.EndPoints[targetIP]; ok {
			log.NamespaceName = ep.NamespaceName
			log.PodName = ep.EndPointName

			var labelSlice []string
			for k, v := range ep.Labels {
				labelSlice = append(labelSlice, k+"="+v)
			}
			sort.Strings(labelSlice)
			log.Labels = strings.Join(labelSlice, ",")

			if len(ep.Containers) > 0 {
				log.ContainerID = ep.Containers[0]
			}
		}
		ne.EndPointsLock.RUnlock()
	}

	return log
}

// monitorLoggedPackets Function
func (ne *NetworkPolicyEnforcer) monitorLoggedPackets() {

	// Configure nflog
	config := nflog.Config{
		Group:    0,
		Copymode: nflog.CopyPacket,
	}

	nf, err := nflog.Open(&config)
	if err != nil {
		if ne.Logger != nil {
			ne.Logger.Errf("could not open nflog socket: %v", err)
		}
		return
	}

	// We do not defer nf.Close() here because we want it to run in the background.
	// It will be closed when DestroyNetworkPolicyEnforcer is called.

	// Increase socket read buffer size to avoid dropped logs
	if err := nf.Con.SetReadBuffer(2 * 1024 * 1024); err != nil {
		if ne.Logger != nil {
			ne.Logger.Errf("failed to set read buffer: %v", err)
		}
	}

	// Avoid receiving ENOBUFS errors
	if err := nf.SetOption(netlink.NoENOBUFS, true); err != nil {
		if ne.Logger != nil {
			ne.Logger.Errf("failed to set netlink option: %v", err)
		}
	}

	// Setup context for cancellation
	ctx, cancel := context.WithCancel(context.Background())
	ne.cancelNflog = cancel

	// Fast decoders for gopacket
	var (
		ip4   layers.IPv4
		ip6   layers.IPv6
		tcp   layers.TCP
		udp   layers.UDP
		sctp  layers.SCTP
		icmp4 layers.ICMPv4
		icmp6 layers.ICMPv6
	)

	parser4 := gopacket.NewDecodingLayerParser(layers.LayerTypeIPv4, &ip4, &tcp, &udp, &sctp, &icmp4)
	parser6 := gopacket.NewDecodingLayerParser(layers.LayerTypeIPv6, &ip6, &tcp, &udp, &sctp, &icmp6)

	// Ignore errors from missing layers (e.g. payload without TCP)
	parser4.IgnoreUnsupported = true
	parser6.IgnoreUnsupported = true

	// hook that is called for every received packet
	hook := func(attrs nflog.Attribute) int {
		var payload []byte
		logPrefix := ""

		if attrs.Payload != nil {
			payload = *attrs.Payload
		}
		if attrs.Prefix != nil {
			logPrefix = *attrs.Prefix
		}

		info := parsePacket(payload, parser4, parser6, &ip4, &ip6, &tcp, &udp, &sctp)
		if info.srcIP == "" && info.dstIP == "" {
			return 0
		}

		parts := strings.Split(logPrefix, " ")
		var targetIP, direction string
		if len(parts) > 1 {
			direction = parts[1]
		}
		if direction == "Egress" || direction == "OUTPUT" {
			targetIP = info.srcIP
		} else if direction == "Ingress" || direction == "INPUT" {
			targetIP = info.dstIP
		}

		// Quota Log Silencer:
		// For policy drops, emit ONE alert per quota window.
		policyName := ""
		if len(parts) > 0 {
			policyName = parts[0]
		}
		isNamedPolicy := policyName != "" && policyName != "Default" && policyName != "Host"
		quotaLevel := ""
		if len(parts) > 3 {
			quotaLevel = parts[3]
		}
		// A quota rule will have a limit appended as parts[4].
		isQuotaRule := isNamedPolicy && len(parts) > 4

		if isQuotaRule {
			isContainer := quotaLevel == "pod" || quotaLevel == "policy"

			var silencerKey string
			if isContainer {
				silencerKey = fmt.Sprintf("pod|%s|%s|%s", targetIP, policyName, direction)
			} else {
				silencerKey = fmt.Sprintf("host||%s|%s", policyName, direction)
			}

			if _, silenced := ne.QuotaSilencer.Load(silencerKey); silenced {
				return 0 // Already alerted for this quota window — drop silently
			}
			ne.QuotaSilencer.Store(silencerKey, struct{}{})
		} else {
			// For host/default rules, keep the 10-second flow rate limiter
			flowKey := fmt.Sprintf("%s:%d->%s:%d/%d-%s", info.srcIP, info.srcPort, info.dstIP, info.dstPort, info.protocol, logPrefix)
			if lastSeen, loaded := ne.LogCache.Load(flowKey); loaded {
				if time.Since(lastSeen.(time.Time)) < 10*time.Second {
					return 0
				}
			}
			ne.LogCache.Store(flowKey, time.Now())
		}

		log := ne.buildKubeArmorLog(info, logPrefix, parts)
		ne.Logger.PushLog(log)

		return 0
	}

	errFunc := func(e error) int {

		// If context is cancelled (shutdown), ignore errors and return
		if ctx.Err() != nil {
			return 0
		}

		if ne.Logger != nil {
			ne.Logger.Errf("NFLOG hook error: %v", e)
		}
		return 0
	}

	// Register and block
	if err := nf.RegisterWithErrorFunc(ctx, hook, errFunc); err != nil {
		if ne.Logger != nil {
			ne.Logger.Errf("failed to register nflog hook: %v", err)
		}
		return
	}

	<-ctx.Done()
	if err := nf.Close(); err != nil {
		ne.Logger.Errf("Failed to close nflog: %v", err)
	}
}

// nodeAddrs returns the addresses of the node's interfaces (KubeArmor runs in the host network)
func nodeAddrs() map[string]bool {
	ips := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			ips[ipNet.IP.String()] = true
		}
	}
	return ips
}

// maxEntriesPerList caps the entries of one from/to or ports list. google/nftables v0.3.0 sends the
// elements of a set in one netlink attribute (16-bit length), so larger lists are silently cut short
// in the kernel. Fixed upstream (google/nftables#303), but not yet in a tagged release.
const maxEntriesPerList = 1000

// UpdateNetworkSecurityPolicies Function
func (ne *NetworkPolicyEnforcer) UpdateNetworkSecurityPolicies(secPolicies []tp.NetworkSecurityPolicy, endpoints []tp.EndPoint, containers map[string]tp.Container) {

	// hostNetwork pods report a node address as their pod IP, but their traffic is host traffic:
	// they are left out, so host alerts aren't attributed to them and forward rules don't match them
	nodeIPs := nodeAddrs()
	isPodIP := func(ip string) bool { return ip != "" && !nodeIPs[ip] }

	ne.EndPointsLock.Lock()
	ne.EndPoints = make(map[string]tp.EndPoint)
	for _, ep := range endpoints {
		if isPodIP(ep.PodIP) {
			ne.EndPoints[ep.PodIP] = ep
		}
	}
	ne.EndPointsLock.Unlock()

	ne.RulesLock.Lock()
	defer ne.RulesLock.Unlock()

	var newRules []NetworkRule
	var allQuotas []QuotaObj
	hasAllowPolicy := false

	// neededTimers collects quotaName -> durationSeconds for all quotas in
	// this update. Used below for selective timer management so that unrelated
	// quota windows are not reset when an unrelated policy changes.

	neededTimers := map[string]uint32{}
	matchedPods := make(map[string]bool)

	// IPs of the pods on this node: host rules applied to forwarded traffic match only
	// traffic from (egress) or to (ingress) these pods. Sorted so the rules are stable.
	var localPodIPs []string
	for _, ep := range endpoints {
		if isPodIP(ep.PodIP) {
			localPodIPs = append(localPodIPs, ep.PodIP)
		}
	}
	slices.Sort(localPodIPs)
	localPodIPs = slices.Compact(localPodIPs)

	// generate Rules
	for _, policy := range secPolicies {

		policyName, _ := policy.Metadata["policyName"]

		isPodPolicy := len(policy.Spec.Selector.Identities) > 0

		// only host policies switch the host chains to the default posture
		if !isPodPolicy && strings.EqualFold(policy.Spec.Action, "Allow") {
			hasAllowPolicy = true
		}

		policyLevel := "pod"
		if strings.EqualFold(policy.Spec.Level, "policy") {
			policyLevel = "policy"
		}

		if isPodPolicy && policy.Spec.ApplyOnForward {
			ne.Logger.Warnf("Policy %s uses 'applyOnForward' but targets pods — it is only applicable to host policies (nodeSelector) and will be ignored.", policyName)
		}

		// forwardRules copies a host rule to the FORWARD chains (traffic routed through the node,
		// e.g. pods) when the policy sets applyOnForward. Only Block/Audit rules with a CIDR or a port:
		// a rule with neither would match all forwarded traffic.
		forwardRules := func(direction string, peers []tp.NetworkPeer, ports []tp.PortType, ifaces []string, action, limit, duration string, idx int) {
			if isPodPolicy || !policy.Spec.ApplyOnForward || len(localPodIPs) == 0 {
				return
			}
			hasCIDR := slices.ContainsFunc(peers, func(p tp.NetworkPeer) bool { return p.IPBlock != nil && p.IPBlock.CIDR != "" })
			hasPort := slices.ContainsFunc(ports, func(p tp.PortType) bool { return p.Port != "" })
			switch {
			case limit != "" && duration != "":
				ne.Logger.Warnf("Policy %s %s[%d]: quota rules are not applied to forwarded traffic.", policyName, strings.ToLower(direction), idx)
			case !strings.EqualFold(action, "Block") && !strings.EqualFold(action, "Audit"):
				ne.Logger.Warnf("Policy %s %s[%d]: only Block and Audit rules are applied to forwarded traffic.", policyName, strings.ToLower(direction), idx)
			case !hasCIDR && !hasPort:
				ne.Logger.Warnf("Policy %s %s[%d]: rules applied to forwarded traffic need a CIDR or a port.", policyName, strings.ToLower(direction), idx)
			default:
				newRules = append(newRules, generateRules(direction, peers, ports, ifaces, action, policyName, "", "", idx, &allQuotas, localPodIPs, false, "node")...)
			}
		}

		// Edge case: level:Policy is meaningless on host policies (nodeSelector)
		if !isPodPolicy && strings.EqualFold(policy.Spec.Level, "policy") {
			ne.Logger.Warnf("Policy %s uses 'level: Policy' but targets the host via nodeSelector — 'level' is only applicable to pod policies and will be ignored.", policyName)
		}

		var podIPs []string

		if isPodPolicy {
			// Find matching endpoints and collect their pod IPs
			for _, ep := range endpoints {
				matched := kl.MatchIdentities(policy.Spec.Selector.Identities, ep.Identities)
				if matched {
					if ep.PodIP != "" {
						podIPs = append(podIPs, ep.PodIP)
					}
					matchedPods[ep.EndPointName] = true
				}
			}
		}

		// Ingress
		for idx, ingress := range policy.Spec.Ingress {
			action := policy.Spec.Action
			if action == "" {
				action = "Block" // default action, if not specified in policy
			}

			if ingress.Action != "" {
				action = ingress.Action
			}
			if isPodPolicy && (ingress.Limit == "" || ingress.Duration == "") {
				ne.Logger.Warnf("Policy %s targets Pods but has no limit/duration.", policyName)
				continue
			}
			if len(ingress.From) > maxEntriesPerList || len(ingress.Ports) > maxEntriesPerList {
				ne.Logger.Warnf("Policy %s ingress[%d] has %d CIDRs and %d ports, more than the limit of %d per list; the rule is not applied.", policyName, idx, len(ingress.From), len(ingress.Ports), maxEntriesPerList)
				continue
			}

			rules := generateRules("Ingress", ingress.From, ingress.Ports, ingress.Interface, action, policyName, ingress.Limit, ingress.Duration, idx, &allQuotas, podIPs, isPodPolicy, policyLevel)
			newRules = append(newRules, rules...)
			forwardRules("Ingress", ingress.From, ingress.Ports, ingress.Interface, action, ingress.Limit, ingress.Duration, idx)

			if ingress.Limit != "" && ingress.Duration != "" {
				parsedLimit, err := parseLimitToNFT(ingress.Limit)
				if err != nil {
					ne.Logger.Errf("Policy %s ingress[%d] has invalid limit %q: %v", policyName, idx, ingress.Limit, err)
				} else {
					parsedDuration, err := parseDurationToSeconds(ingress.Duration)
					if err != nil {
						ne.Logger.Errf("Policy %s ingress[%d] has invalid duration %q: %v", policyName, idx, ingress.Duration, err)
					} else if parsedDuration > 0 {
						_ = parsedLimit // quota already registered inside generateRules
						if isPodPolicy && len(podIPs) > 0 && policyLevel != "policy" {
							for _, ip := range podIPs {
								quotaName := sanitizeQuotaName(fmt.Sprintf("quota_%s_Ingress_%d_%s", policyName, idx, ip))
								neededTimers[quotaName] = parsedDuration
							}
						} else {
							quotaName := sanitizeQuotaName(fmt.Sprintf("quota_%s_Ingress_%d", policyName, idx))
							neededTimers[quotaName] = parsedDuration
						}
					}
				}
			}
		}
		// Egress
		for idx, egress := range policy.Spec.Egress {
			action := policy.Spec.Action
			if action == "" {
				action = "Block" // default action, if not specified in policy
			}

			if egress.Action != "" {
				action = egress.Action
			}
			if isPodPolicy && (egress.Limit == "" || egress.Duration == "") {
				ne.Logger.Warnf("Policy %s targets Pods but has no limit/duration.", policyName)
				continue
			}
			if len(egress.To) > maxEntriesPerList || len(egress.Ports) > maxEntriesPerList {
				ne.Logger.Warnf("Policy %s egress[%d] has %d CIDRs and %d ports, more than the limit of %d per list; the rule is not applied.", policyName, idx, len(egress.To), len(egress.Ports), maxEntriesPerList)
				continue
			}

			rules := generateRules("Egress", egress.To, egress.Ports, egress.Interface, action, policyName, egress.Limit, egress.Duration, idx, &allQuotas, podIPs, isPodPolicy, policyLevel)
			newRules = append(newRules, rules...)
			forwardRules("Egress", egress.To, egress.Ports, egress.Interface, action, egress.Limit, egress.Duration, idx)

			if egress.Limit != "" && egress.Duration != "" {
				parsedLimit, err := parseLimitToNFT(egress.Limit)
				if err != nil {
					ne.Logger.Errf("Policy %s egress[%d] has invalid limit %q: %v", policyName, idx, egress.Limit, err)
				} else {
					parsedDuration, err := parseDurationToSeconds(egress.Duration)
					if err != nil {
						ne.Logger.Errf("Policy %s egress[%d] has invalid duration %q: %v", policyName, idx, egress.Duration, err)
					} else if parsedDuration > 0 {
						_ = parsedLimit // quota already registered inside generateRules ??
						if isPodPolicy && len(podIPs) > 0 && policyLevel != "policy" {
							for _, ip := range podIPs {
								quotaName := sanitizeQuotaName(fmt.Sprintf("quota_%s_Egress_%d_%s", policyName, idx, ip))
								neededTimers[quotaName] = parsedDuration
							}
						} else {
							quotaName := sanitizeQuotaName(fmt.Sprintf("quota_%s_Egress_%d", policyName, idx))
							neededTimers[quotaName] = parsedDuration
						}
					}
				}
			}
		}
	}

	// - Stop and remove timers for quotas that no longer exist in any policy.
	// - Leave running timers for unchanged quotas untouched (preserves quota windows).
	// - Start timers only for genuinely new quotas.
	ne.QuotasLock.Lock()
	for name, t := range ne.QuotaTimers {
		if _, stillNeeded := neededTimers[name]; !stillNeeded {
			t.Stop()
			if cancelFn, ok := ne.QuotaCancel[name]; ok {
				cancelFn()
			}
			delete(ne.QuotaTimers, name)
			delete(ne.QuotaCancel, name)
		}
	}
	ne.QuotasLock.Unlock()
	for name, duration := range neededTimers {
		ne.setupQuotaTimer(name, duration)
	}

	// host log
	defaultAction := "accept"
	actionKeyword := "Allow"
	policyName := "Host" // for host logs

	// add Default Posture Rule (Catch-All) if an Allow policy exists, else rule for Host Logs
	if hasAllowPolicy {
		defaultAction = "drop"
		actionKeyword = "Block"
		policyName = "Default" // for default posture alerts

		if cfg.GlobalCfg.HostDefaultNetworkPosture == "audit" {
			defaultAction = "accept"
			actionKeyword = "Audit"
		}
	}

	// log prefix format: "PolicyName Chain Action Level" (e.g., "Default INPUT Block host")

	// INPUT Rule
	inputPrefix := fmt.Sprintf("%s INPUT %s host", policyName, actionKeyword)
	inputRule := fmt.Sprintf("log prefix %q group 0 %s", inputPrefix, defaultAction)

	// OUTPUT Rule
	outputPrefix := fmt.Sprintf("%s OUTPUT %s host", policyName, actionKeyword)
	outputRule := fmt.Sprintf("log prefix %q group 0 %s", outputPrefix, defaultAction)

	// Append rules
	newRules = append(newRules,
		NetworkRule{TableFamily: "ip", Chain: "INPUT", RuleContent: inputRule},
		NetworkRule{TableFamily: "ip", Chain: "OUTPUT", RuleContent: outputRule},
		NetworkRule{TableFamily: "ip6", Chain: "INPUT", RuleContent: inputRule},
		NetworkRule{TableFamily: "ip6", Chain: "OUTPUT", RuleContent: outputRule},
	)

	ne.Rules = newRules

	if applied, err := ne.applyNFTables(hasAllowPolicy, allQuotas); err != nil {
		ne.Logger.Errf("Failed to apply network policies: %v", err)
	} else if applied {
		for podName := range matchedPods {
			ne.Logger.Printf("Successfully updated and applied network security rule for pod %s", podName)
		}
	}
}

func parseLimitToNFT(limit string) (string, error) {
	if limit == "" {
		return "", fmt.Errorf("empty limit")
	}
	limit = strings.TrimSpace(limit)

	// Split numeric prefix from unit suffix
	i := 0
	for i < len(limit) && (limit[i] >= '0' && limit[i] <= '9') {
		i++
	}
	if i == 0 {
		return "", fmt.Errorf("invalid limit %q: no numeric prefix", limit)
	}

	value, err := strconv.ParseUint(limit[:i], 10, 64)
	if err != nil {
		return "", fmt.Errorf("invalid limit value %q: %v", limit[:i], err)
	}

	unit := strings.ToUpper(strings.TrimSpace(limit[i:]))

	var bytes uint64
	switch unit {
	case "KB", "K":
		bytes = value * 1024
	case "MB", "M":
		bytes = value * 1024 * 1024
	case "GB", "G", "":
		// default to GB if no unit given
		bytes = value * 1024 * 1024 * 1024
	default:
		return "", fmt.Errorf("invalid limit unit %q: expected KB, MB, or GB", unit)
	}

	return fmt.Sprintf("%d bytes", bytes), nil
}

func parseDurationToSeconds(d string) (uint32, error) {
	if d == "" {
		return 0, nil
	}
	parsed, err := time.ParseDuration(d)
	if err != nil {
		return 0, err
	}
	return uint32(parsed.Seconds()), nil
}

// quotaNameReplacer is a package-level singleton to avoid allocating a new
// strings.Replacer on every sanitizeQuotaName call (called in tight loops).
var quotaNameReplacer = strings.NewReplacer("-", "_", " ", "_", ".", "_", ":", "_")

// sanitizeQuotaName replaces characters that are invalid in nftables quota
// object names (hyphens, spaces, dots, colons) with underscores.
func sanitizeQuotaName(name string) string {
	return quotaNameReplacer.Replace(name)
}

func generateRules(direction string, peers []tp.NetworkPeer, ports []tp.PortType, ifaces []string, action, policyName string, limit string, duration string, ruleIdx int, quotas *[]QuotaObj, podIPs []string, isPodPolicy bool, policyLevel string) []NetworkRule { // shorten this function signature later if needed
	var rules []NetworkRule

	if isPodPolicy && len(podIPs) == 0 {
		return rules // Podpolicy but no matching pods.
	}

	// Allow -> accept (no log)
	// Block -> log + drop
	// Audit -> log + accept

	nftAction := "drop"
	shouldLog := true

	act := strings.ToLower(action)
	switch act {
	case "allow":
		nftAction = "accept"
		shouldLog = false
	case "audit":
		nftAction = "accept"
		shouldLog = true
	default:
		// Block
		nftAction = "drop"
		shouldLog = true
	}

	logLevelStr := " host"
	if isPodPolicy || policyLevel == "node" { // "node": host rule applied to forwarded traffic
		logLevelStr = " " + policyLevel
	}
	logPrefix := policyName + " " + direction + " " + action + logLevelStr
	if limit != "" {
		logPrefix = logPrefix + " " + limit
	}

	// Collect CIDRs
	var ipv4CIDRs []string
	var ipv6CIDRs []string
	for _, peer := range peers {
		if peer.IPBlock == nil || peer.IPBlock.CIDR == "" {
			continue
		}

		if strings.Contains(peer.IPBlock.CIDR, ":") {
			ipv6CIDRs = append(ipv6CIDRs, peer.IPBlock.CIDR)
		} else {
			ipv4CIDRs = append(ipv4CIDRs, peer.IPBlock.CIDR)
		}
	}

	var podIPv4s []string
	var podIPv6s []string
	for _, ip := range podIPs { // won't it be always ip4 address
		if strings.Contains(ip, ":") {
			podIPv6s = append(podIPv6s, ip)
		} else {
			podIPv4s = append(podIPv4s, ip)
		}
	}

	// Collect interfaces
	var ifaceSet []string
	for _, iface := range ifaces {
		if iface != "" {
			ifaceSet = append(ifaceSet, fmt.Sprintf("%q", iface))
		}
	}

	// Collect ports
	protoPorts := map[string][]string{} // protocol -> ports
	for _, port := range ports {

		if port.Port == "" {
			continue
		}

		proto := "tcp"
		if port.Protocol != "" {
			proto = strings.ToLower(port.Protocol)
		}

		startPort := resolvePort(port.Port)

		finalPort := startPort
		if port.EndPort != nil {
			finalPort = fmt.Sprintf("%s-%d", startPort, *port.EndPort)
		}

		protoPorts[proto] = append(protoPorts[proto], finalPort)
	}

	// nodePodMatch gives a "node" rule (host rule on forwarded traffic) its direction:
	// egress = from this node's pods, ingress = to them. The FORWARD hook has no direction itself.
	nodePodMatch := func(addrFamily string, pods []string) []string {
		if policyLevel != "node" || isPodPolicy || len(pods) == 0 {
			return nil
		}
		dir := "daddr"
		if direction == "Egress" {
			dir = "saddr"
		}
		if len(pods) == 1 {
			return []string{fmt.Sprintf("%s %s %s", addrFamily, dir, pods[0])}
		}
		return []string{fmt.Sprintf("%s %s { %s }", addrFamily, dir, strings.Join(pods, ", "))}
	}

	buildRule := func(tableFamily, addrFamily string, cidrs []string, pods []string) {
		var chains []string
		if isPodPolicy || policyLevel == "node" {
			chains = []string{"FORWARD"}
		} else {
			if direction == "Ingress" {
				chains = []string{"INPUT"}
			} else {
				chains = []string{"OUTPUT"}
			}
		}

		// shift this block to helper function
		hasQuota := false
		parsedLimitStr := ""
		if limit != "" && duration != "" {
			parsedDuration, _ := parseDurationToSeconds(duration)
			if parsedDuration > 0 {
				parsed, err := parseLimitToNFT(limit)
				if err == nil {
					hasQuota = true
					parsedLimitStr = parsed
				}
			}
		}
		// Quotas strictly enforce overall traffic boundaries and ignore specific ports/CIDRs.
		if hasQuota {
			if isPodPolicy {
				if len(pods) > 0 {
					var sharedQuotaName string
					if policyLevel == "policy" {
						sharedQuotaName = sanitizeQuotaName(fmt.Sprintf("quota_%s_%s_%d", policyName, direction, ruleIdx))
						*quotas = append(*quotas, QuotaObj{Name: sharedQuotaName, Limit: parsedLimitStr})
					}

					for _, pod := range pods {
						var quotaName string
						if policyLevel == "policy" {
							quotaName = sharedQuotaName
						} else {
							quotaName = sanitizeQuotaName(fmt.Sprintf("quota_%s_%s_%d_%s", policyName, direction, ruleIdx, pod))
							*quotas = append(*quotas, QuotaObj{Name: quotaName, Limit: parsedLimitStr})
						}

						var podParts []string
						// Pod-level quota rules match solely on the pod IP.
						// Interface, CIDR, and Port filters do not apply to pod policies.
						dir := "daddr"
						if direction == "Egress" {
							dir = "saddr"
						}
						podParts = append(podParts, fmt.Sprintf("%s %s %s", addrFamily, dir, pod))

						overParts := append([]string(nil), podParts...)
						overParts = append(overParts, fmt.Sprintf("quota name %q", quotaName))
						if shouldLog {
							overParts = append(overParts, fmt.Sprintf("log prefix %q group 0", logPrefix))
						}
						overParts = append(overParts, nftAction)

						underParts := append([]string(nil), podParts...)
						underParts = append(underParts, "accept")

						for _, ch := range chains {
							rules = append(rules, NetworkRule{TableFamily: tableFamily, Chain: ch, RuleContent: strings.Join(overParts, " ")})
							rules = append(rules, NetworkRule{TableFamily: tableFamily, Chain: ch, RuleContent: strings.Join(underParts, " ")})
						}
					}
				}
			} else {
				// Host-level global quota (matches universally on the direction chain)
				quotaName := sanitizeQuotaName(fmt.Sprintf("quota_%s_%s_%d", policyName, direction, ruleIdx))
				*quotas = append(*quotas, QuotaObj{Name: quotaName, Limit: parsedLimitStr})

				var overParts []string
				overParts = append(overParts, fmt.Sprintf("quota name %q", quotaName))
				if shouldLog {
					overParts = append(overParts, fmt.Sprintf("log prefix %q group 0", logPrefix))
				}
				overParts = append(overParts, nftAction)

				underParts := []string{"accept"}

				for _, ch := range chains {
					rules = append(rules, NetworkRule{TableFamily: tableFamily, Chain: ch, RuleContent: strings.Join(overParts, " ")})
					rules = append(rules, NetworkRule{TableFamily: tableFamily, Chain: ch, RuleContent: strings.Join(underParts, " ")})
				}
			}
			return
		}

		// If no ports specified, build a single rule
		if len(protoPorts) == 0 {
			var parts []string

			// Interface
			if len(ifaceSet) > 0 {
				op := "iifname"
				if direction == "Egress" {
					op = "oifname"
				}

				if len(ifaceSet) == 1 {
					parts = append(parts, fmt.Sprintf("%s %s", op, ifaceSet[0]))
				} else {
					parts = append(parts, fmt.Sprintf("%s { %s }", op, strings.Join(ifaceSet, ", ")))
				}
			}

			parts = append(parts, nodePodMatch(addrFamily, pods)...)

			// CIDR (Peers) — use addrFamily prefix so it works in both ip and inet tables
			if len(cidrs) > 0 {
				dir := "saddr"
				if direction == "Egress" {
					dir = "daddr"
				}

				if len(cidrs) == 1 {
					parts = append(parts, fmt.Sprintf("%s %s %s", addrFamily, dir, cidrs[0]))
				} else {
					parts = append(parts, fmt.Sprintf("%s %s { %s }", addrFamily, dir, strings.Join(cidrs, ", ")))
				}
			}

			if shouldLog {
				parts = append(parts, fmt.Sprintf("log prefix %q group 0", logPrefix))
			}
			parts = append(parts, nftAction)
			for _, ch := range chains {
				rules = append(rules, NetworkRule{
					TableFamily: tableFamily,
					Chain:       ch,
					RuleContent: strings.Join(parts, " "),
				})
			}

			return
		}

		// Build rule per protocol (sorted, so rule order is the same on every call)
		for _, proto := range slices.Sorted(maps.Keys(protoPorts)) {
			ports := protoPorts[proto]
			var parts []string

			// Interface
			if len(ifaceSet) > 0 {
				op := "iifname"
				if direction == "Egress" {
					op = "oifname"
				}

				if len(ifaceSet) == 1 {
					parts = append(parts, fmt.Sprintf("%s %s", op, ifaceSet[0]))
				} else {
					parts = append(parts, fmt.Sprintf("%s { %s }", op, strings.Join(ifaceSet, ", ")))
				}
			}

			parts = append(parts, nodePodMatch(addrFamily, pods)...)

			// CIDR (Peers) — use addrFamily prefix so it works in both ip and inet tables
			if len(cidrs) > 0 {
				dir := "saddr"
				if direction == "Egress" {
					dir = "daddr"
				}

				if len(cidrs) == 1 {
					parts = append(parts, fmt.Sprintf("%s %s %s", addrFamily, dir, cidrs[0]))
				} else {
					parts = append(parts, fmt.Sprintf("%s %s { %s }", addrFamily, dir, strings.Join(cidrs, ", ")))
				}
			}

			// Ports
			if len(ports) == 1 {
				parts = append(parts, fmt.Sprintf("%s dport %s", proto, ports[0]))
			} else {
				parts = append(parts, fmt.Sprintf("%s dport { %s }", proto, strings.Join(ports, ", ")))
			}

			if shouldLog {
				parts = append(parts, fmt.Sprintf("log prefix %q group 0", logPrefix))
			}
			parts = append(parts, nftAction)
			for _, ch := range chains {
				rules = append(rules, NetworkRule{TableFamily: tableFamily, Chain: ch, RuleContent: strings.Join(parts, " ")})
			}
		}
	}

	hasQuota := limit != "" && duration != ""

	// If the rule specifies CIDRs only for one address family, don't emit a
	// CIDR-less (match-all) rule for the other family; it would otherwise
	// apply the action to all traffic of that family.
	// Quota rules ignore CIDRs, so they are unaffected.
	hasCIDRs := len(ipv4CIDRs) > 0 || len(ipv6CIDRs) > 0
	skipV4 := !hasQuota && hasCIDRs && len(ipv4CIDRs) == 0
	skipV6 := !hasQuota && hasCIDRs && len(ipv6CIDRs) == 0

	// pod rules and "node" rules need pods of the family
	needsPods := isPodPolicy || policyLevel == "node"

	if !skipV4 && (!needsPods || len(podIPv4s) > 0) {
		if hasQuota || isPodPolicy {
			// Pod rules (quota or not) go to inet table
			buildRule("inet", "ip", ipv4CIDRs, podIPv4s)
		} else {
			// Host-only rules stay in ip table
			buildRule("ip", "ip", ipv4CIDRs, podIPv4s)
		}
	}

	if !skipV6 && (!needsPods || len(podIPv6s) > 0) {
		if hasQuota || isPodPolicy {
			// Pod rules (quota or not) go to inet table.
			// For Host policies with quotas, we only compile the global quota once in the IPv4/inet block above,
			// so we skip compiling it a second time here to prevent duplicate rule and named quota generation.
			if isPodPolicy {
				buildRule("inet", "ip6", ipv6CIDRs, podIPv6s)
			}
		} else {
			// Host-only rules stay in ip6 table
			buildRule("ip6", "ip6", ipv6CIDRs, podIPv6s)
		}
	}

	return rules
}

// rulesEqual reports whether two rule sets are equal, including order,
// since nft evaluates rules in a chain top to bottom.
func rulesEqual(a, b []NetworkRule) bool {
	return slices.Equal(a, b)
}

// quotasEqual reports whether two quota sets are equal, ignoring order and
// duplicates (a policy-level quota is listed once per IP family of its pods).
func quotasEqual(a, b []QuotaObj) bool {
	toMap := func(qs []QuotaObj) map[string]string {
		m := make(map[string]string, len(qs))
		for _, q := range qs {
			m[q.Name] = q.Limit
		}
		return m
	}
	return maps.Equal(toMap(a), toMap(b))
}

// applyNFTables applies the current rules via netlink (google/nftables). It returns
// applied=false (and no error) when nothing changed since the last successful apply,
// in which case nothing is sent to the kernel.
func (ne *NetworkPolicyEnforcer) applyNFTables(hasAllowPolicy bool, quotas []QuotaObj) (bool, error) {
	chainPolicy := "accept"
	if hasAllowPolicy {
		if cfg.GlobalCfg.HostDefaultNetworkPosture == "audit" {
			chainPolicy = "accept"
		} else {
			chainPolicy = "drop"
		}
	}

	// Tables removed from outside (e.g. `nft flush ruleset`): forget the applied state, so everything
	// is rebuilt below, including the quotas (their counters were lost with the table)
	if ne.Initialized && !ne.tablesExist() {
		ne.Logger.Warnf("nftables kubearmor tables were removed externally, re-applying all rules")
		ne.Initialized = false
		ne.ActiveQuotas = nil
	}

	// Nothing changed since the last successful apply: avoid re-applying
	if ne.Initialized && chainPolicy == ne.ActiveChainPolicy &&
		rulesEqual(ne.Rules, ne.ActiveRules) && quotasEqual(quotas, ne.ActiveQuotas) {
		return false, nil
	}

	// 1. Compute Quota change
	var inetQuotasToAdd []QuotaObj
	var inetQuotasToDelete []QuotaObj

	newQuotasMap := make(map[string]QuotaObj)
	for _, q := range quotas {
		newQuotasMap[q.Name] = q
	}

	activeQuotasMap := make(map[string]QuotaObj)
	for _, q := range ne.ActiveQuotas {
		activeQuotasMap[q.Name] = q
	}

	for name, newQ := range newQuotasMap {
		if activeQ, exists := activeQuotasMap[name]; !exists {
			inetQuotasToAdd = append(inetQuotasToAdd, newQ)
		} else if activeQ.Limit != newQ.Limit {
			inetQuotasToDelete = append(inetQuotasToDelete, activeQ)
			inetQuotasToAdd = append(inetQuotasToAdd, newQ)
		}
	}
	for name, activeQ := range activeQuotasMap {
		if _, exists := newQuotasMap[name]; !exists {
			inetQuotasToDelete = append(inetQuotasToDelete, activeQ)
		}
	}

	// 2. Convert all rules to expressions before queueing anything,
	// so an invalid rule never leaves a partial batch on the connection
	ipT := &nftables.Table{Family: nftables.TableFamilyIPv4, Name: "kubearmor"}
	ip6T := &nftables.Table{Family: nftables.TableFamilyIPv6, Name: "kubearmor"}
	inetT := &nftables.Table{Family: nftables.TableFamilyINet, Name: "kubearmor"}

	hostPolicy := nftables.ChainPolicyAccept
	if chainPolicy == "drop" {
		hostPolicy = nftables.ChainPolicyDrop
	}
	podPolicy := nftables.ChainPolicyAccept

	chains := map[string]*nftables.Chain{} // key: "<family> <chain>", e.g. "ip INPUT"
	newChain := func(t *nftables.Table, family, name string, hook *nftables.ChainHook, prio int32, policy *nftables.ChainPolicy) *nftables.Chain {
		ch := &nftables.Chain{Name: name, Table: t, Type: nftables.ChainTypeFilter, Hooknum: hook, Priority: nftables.ChainPriorityRef(nftables.ChainPriority(prio)), Policy: policy}
		chains[family+" "+name] = ch
		return ch
	}
	hostChains := []*nftables.Chain{
		newChain(ipT, "ip", "INPUT", nftables.ChainHookInput, 0, &hostPolicy),
		newChain(ipT, "ip", "OUTPUT", nftables.ChainHookOutput, 0, &hostPolicy),
		newChain(ip6T, "ip6", "INPUT", nftables.ChainHookInput, 0, &hostPolicy),
		newChain(ip6T, "ip6", "OUTPUT", nftables.ChainHookOutput, 0, &hostPolicy),
	}
	// FORWARD chains for host rules applied to forwarded traffic, created only when needed.
	// Always policy accept: the host default posture must never apply to forwarded traffic.
	nodePolicy := nftables.ChainPolicyAccept
	for _, t := range []*nftables.Table{ipT, ip6T} {
		family := "ip"
		if t == ip6T {
			family = "ip6"
		}
		if slices.ContainsFunc(ne.Rules, func(r NetworkRule) bool { return r.TableFamily == family && r.Chain == "FORWARD" }) {
			hostChains = append(hostChains, newChain(t, family, "FORWARD", nftables.ChainHookForward, 0, &nodePolicy))
		}
	}
	podChains := []*nftables.Chain{
		newChain(inetT, "inet", "FORWARD", nftables.ChainHookForward, 1, &podPolicy),
		newChain(inetT, "inet", "INPUT", nftables.ChainHookInput, 1, &podPolicy),
		newChain(inetT, "inet", "OUTPUT", nftables.ChainHookOutput, 1, &podPolicy),
	}

	// static rules first (same as before), followed by the generated rules
	type chainRule struct {
		chain   *nftables.Chain
		content string
	}
	ruleList := []chainRule{
		{chains["inet INPUT"], `iifname "lo" accept`},
		{chains["inet OUTPUT"], `oifname "lo" accept`},
	}
	for _, family := range []string{"ip", "ip6"} {
		ruleList = append(ruleList,
			chainRule{chains[family+" INPUT"], `iifname "lo" accept`},
			chainRule{chains[family+" INPUT"], `ct state { established, related } accept`},
			chainRule{chains[family+" OUTPUT"], `oifname "lo" accept`},
			chainRule{chains[family+" OUTPUT"], `ct state { established, related } accept`},
		)
		if ch, ok := chains[family+" FORWARD"]; ok {
			ruleList = append(ruleList, chainRule{ch, `ct state { established, related } accept`})
		}
	}
	for _, r := range ne.Rules {
		ch, ok := chains[r.TableFamily+" "+r.Chain]
		if !ok {
			return false, fmt.Errorf("unknown chain %s %s", r.TableFamily, r.Chain)
		}
		ruleList = append(ruleList, chainRule{ch, r.RuleContent})
	}

	type builtRule struct {
		rule *nftables.Rule
		sets []anonSet
	}
	var builtRules []builtRule
	setID := uint32(0)
	for _, r := range ruleList {
		exprs, sets, err := nftRuleExprs(r.chain.Table, r.content, &setID)
		if err != nil {
			return false, fmt.Errorf("invalid rule %q: %w", r.content, err)
		}
		builtRules = append(builtRules, builtRule{&nftables.Rule{Table: r.chain.Table, Chain: r.chain, Exprs: exprs}, sets})
	}

	var quotaObjs []*nftables.QuotaObj
	for _, q := range inetQuotasToAdd {
		limit, err := strconv.ParseUint(strings.TrimSuffix(q.Limit, " bytes"), 10, 64)
		if err != nil {
			return false, fmt.Errorf("invalid quota limit %q: %w", q.Limit, err)
		}
		quotaObjs = append(quotaObjs, &nftables.QuotaObj{Table: inetT, Name: q.Name, Bytes: limit, Over: true})
	}

	// 3. Queue the batch (same steps as the previous nft script)
	c := ne.nftConn
	if c == nil {
		return false, fmt.Errorf("nftables connection is not initialized")
	}

	// Ensure tables exist, so the deletes below never fail
	c.AddTable(ipT)
	c.AddTable(ip6T)
	c.AddTable(inetT)

	// First run: wipe inet table to ensure a clean slate
	if !ne.Initialized {
		c.DelTable(inetT)
		c.AddTable(inetT)
	}

	// Delete and recreate host tables to cleanly rebuild them
	c.DelTable(ipT)
	c.DelTable(ip6T)
	c.AddTable(ipT)
	c.AddTable(ip6T)

	// Host chains are new, pod chains persist (add is a no-op if they exist) and get flushed
	for _, ch := range hostChains {
		c.AddChain(ch)
	}
	for _, ch := range podChains {
		c.AddChain(ch)
		c.FlushChain(ch)
	}

	// Quota delta
	for _, q := range inetQuotasToDelete {
		c.DeleteObject(&nftables.QuotaObj{Table: inetT, Name: q.Name})
	}
	for _, q := range quotaObjs {
		c.AddObj(q)
	}

	// Rules (with their anonymous sets)
	for _, br := range builtRules {
		for _, s := range br.sets {
			if err := c.AddSet(s.set, s.elems); err != nil {
				return false, err
			}
		}
		c.AddRule(br.rule)
	}

	// 4. Send everything to the kernel in a single atomic transaction
	if err := c.Flush(); err != nil {
		return false, fmt.Errorf("nftables apply error: %w", err)
	}

	// Update Delta Engine Cache (only after a successful apply)
	ne.ActiveRules = make([]NetworkRule, len(ne.Rules))
	copy(ne.ActiveRules, ne.Rules)
	ne.ActiveQuotas = make([]QuotaObj, len(quotas))
	copy(ne.ActiveQuotas, quotas)
	ne.ActiveChainPolicy = chainPolicy
	ne.Initialized = true

	return true, nil
}

// tablesExist reports whether the ip, ip6 and inet kubearmor tables all exist.
// Without a connection, or if the tables can't be listed, they are assumed to exist.
func (ne *NetworkPolicyEnforcer) tablesExist() bool {
	if ne.nftConn == nil {
		return true
	}
	tables, err := ne.nftConn.ListTables()
	if err != nil {
		ne.Logger.Warnf("failed to list nftables tables: %v", err)
		return true
	}
	found := 0
	for _, t := range tables {
		if t.Name == "kubearmor" && (t.Family == nftables.TableFamilyIPv4 || t.Family == nftables.TableFamilyIPv6 || t.Family == nftables.TableFamilyINet) {
			found++
		}
	}
	return found == 3
}

// anonSet is an anonymous set (e.g. `{ 80, 443 }`) used by a rule
type anonSet struct {
	set   *nftables.Set
	elems []nftables.SetElement
}

// valRange is an inclusive [from, to] range of big-endian values;
// mask is set for prefixes (CIDRs, "eth*") so they are matched like nft does
type valRange struct {
	from, to, mask []byte
}

// tokenizeNFTRule splits a rule string into tokens; quoted strings and braces are single tokens
func tokenizeNFTRule(s string) []string {
	var toks []string
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == ' ' || c == ',':
			i++
		case c == '{' || c == '}':
			toks = append(toks, string(c))
			i++
		case c == '"':
			j := i + 1
			for ; j < len(s) && s[j] != '"'; j++ {
				if s[j] == '\\' {
					j++ // skip escaped char
				}
			}
			j = min(j+1, len(s))
			toks = append(toks, s[i:j])
			i = j
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" ,{}\"", rune(s[j])) {
				j++
			}
			toks = append(toks, s[i:j])
			i = j
		}
	}
	return toks
}

// nftRuleExprs converts a rule string (as built by generateRules, e.g.
// `ip saddr 10.0.0.1 tcp dport { 80, 443 } log prefix "x" group 0 drop`)
// into nftables expressions, plus any anonymous sets the rule needs.
func nftRuleExprs(t *nftables.Table, rule string, setID *uint32) ([]expr.Any, []anonSet, error) {
	toks := tokenizeNFTRule(rule)
	i := 0
	next := func() string {
		if i >= len(toks) {
			return ""
		}
		i++
		return toks[i-1]
	}
	// values reads a single value or a `{ a, b }` list
	values := func() []string {
		v := next()
		if v == "" {
			return nil // missing value
		}
		if v != "{" {
			return []string{v}
		}
		var vals []string
		for v = next(); v != "}" && v != ""; v = next() {
			vals = append(vals, v)
		}
		return vals
	}

	var exprs []expr.Any
	var sets []anonSet

	// addSet adds an anonymous interval set and a lookup of register 1 in it.
	// IDs/names are set here so the lookup can reference the set within the same batch
	addSet := func(keyType nftables.SetDatatype, elems []nftables.SetElement) {
		*setID++
		s := &nftables.Set{Table: t, ID: *setID, Name: "__set%d", Anonymous: true, Constant: true, Interval: true, KeyType: keyType}
		sets = append(sets, anonSet{set: s, elems: elems})
		exprs = append(exprs, &expr.Lookup{SourceRegister: 1, SetName: s.Name, SetID: s.ID})
	}

	// match loads a value into register 1 and compares it against vals:
	// one value -> cmp/range, multiple values -> anonymous interval set lookup
	match := func(load []expr.Any, keyType nftables.SetDatatype, vals []string, parse func(string) (valRange, error)) error {
		var ranges []valRange
		for _, v := range vals {
			r, err := parse(v)
			if err != nil {
				return err
			}
			if bytes.Compare(r.from, r.to) > 0 {
				return fmt.Errorf("invalid range %q", v)
			}
			ranges = append(ranges, r)
		}
		if len(ranges) == 0 {
			return fmt.Errorf("missing value")
		}
		exprs = append(exprs, load...)
		if len(ranges) > 1 {
			addSet(keyType, intervalElems(ranges))
			return nil
		}
		r := ranges[0]
		switch {
		case bytes.Equal(r.from, r.to):
			exprs = append(exprs, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: r.from})
		case r.mask != nil && keyType == nftables.TypeIFName:
			// "eth*": compare only the name prefix
			exprs = append(exprs, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: bytes.TrimRight(r.from, "\x00")})
		case r.mask != nil:
			exprs = append(exprs,
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: uint32(len(r.mask)), Mask: r.mask, Xor: make([]byte, len(r.mask))},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: r.from})
		default:
			exprs = append(exprs, &expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: r.from, ToData: r.to})
		}
		return nil
	}

	for i < len(toks) {
		var err error
		switch tok := next(); tok {
		case "iifname", "oifname":
			key := expr.MetaKeyIIFNAME
			if tok == "oifname" {
				key = expr.MetaKeyOIFNAME
			}
			vals := values()
			if slices.Contains(vals, `"*"`) {
				// "*" matches every interface, so skip the match (an empty prefix is rejected by the kernel)
				break
			}
			err = match([]expr.Any{&expr.Meta{Key: key, Register: 1}}, nftables.TypeIFName, vals, parseIfname)

		case "ip", "ip6":
			// saddr offset/len within the IPv4/IPv6 header; daddr follows saddr
			size, offset, proto, keyType := 4, uint32(12), byte(unix.NFPROTO_IPV4), nftables.TypeIPAddr
			if tok == "ip6" {
				size, offset, proto, keyType = 16, 8, unix.NFPROTO_IPV6, nftables.TypeIP6Addr
			}
			switch dir := next(); dir {
			case "saddr":
			case "daddr":
				offset += uint32(size)
			default:
				return nil, nil, fmt.Errorf("unsupported %s selector %q", tok, dir)
			}
			load := []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: uint32(size)},
			}
			err = match(load, keyType, values(), func(v string) (valRange, error) { return parseAddr(v, size) })

		case "tcp", "udp", "sctp":
			proto := map[string]byte{"tcp": unix.IPPROTO_TCP, "udp": unix.IPPROTO_UDP, "sctp": unix.IPPROTO_SCTP}[tok]
			if sel := next(); sel != "dport" {
				return nil, nil, fmt.Errorf("unsupported %s selector %q", tok, sel)
			}
			load := []expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, // dport
			}
			err = match(load, nftables.TypeInetService, values(), func(v string) (valRange, error) { return parsePort(tok, v) })

		case "ct":
			// only `ct state { established, related }` is used
			if sel := next(); sel != "state" {
				return nil, nil, fmt.Errorf("unsupported ct selector %q", sel)
			}
			// matched as a bitmask: (state & bits) != 0
			states := map[string]uint32{"established": expr.CtStateBitESTABLISHED, "related": expr.CtStateBitRELATED}
			var bits uint32
			for _, v := range values() {
				bit, ok := states[v]
				if !ok {
					return nil, nil, fmt.Errorf("unsupported ct state %q", v)
				}
				bits |= bit
			}
			exprs = append(exprs,
				&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(bits), Xor: make([]byte, 4)},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
			)

		case "quota":
			// `quota name "<name>"` references a named quota object
			if next() != "name" {
				return nil, nil, fmt.Errorf("expected quota name")
			}
			var name string
			if name, err = strconv.Unquote(next()); err == nil {
				exprs = append(exprs, &expr.Objref{Type: unix.NFT_OBJECT_QUOTA, Name: name})
			}

		case "log":
			// `log prefix "<prefix>" group <n>`
			var prefix string
			var group uint64
			if next() != "prefix" {
				return nil, nil, fmt.Errorf("expected log prefix")
			}
			if prefix, err = strconv.Unquote(next()); err != nil {
				break
			}
			if next() != "group" {
				return nil, nil, fmt.Errorf("expected log group")
			}
			if group, err = strconv.ParseUint(next(), 10, 16); err != nil {
				break
			}
			exprs = append(exprs, &expr.Log{Key: 1<<unix.NFTA_LOG_PREFIX | 1<<unix.NFTA_LOG_GROUP, Group: uint16(group), Data: []byte(prefix)})

		case "accept":
			exprs = append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
		case "drop":
			exprs = append(exprs, &expr.Verdict{Kind: expr.VerdictDrop})
		default:
			return nil, nil, fmt.Errorf("unsupported token %q", tok)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	return exprs, sets, nil
}

// parseAddr parses an IP or CIDR into an inclusive address range
func parseAddr(v string, size int) (valRange, error) {
	if !strings.Contains(v, "/") {
		v = fmt.Sprintf("%s/%d", v, size*8)
	}
	_, n, err := net.ParseCIDR(v)
	if err != nil {
		return valRange{}, err
	}
	if len(n.IP) != size {
		return valRange{}, fmt.Errorf("address family mismatch for %q", v)
	}
	to := make([]byte, size)
	for i := range to {
		to[i] = n.IP[i] | ^n.Mask[i]
	}
	return valRange{from: n.IP, to: to, mask: n.Mask}, nil
}

// parsePort parses a port, a port range ("80-90") or a service name
func parsePort(proto, v string) (valRange, error) {
	lookup := func(s string) ([]byte, error) {
		p, err := net.LookupPort(proto, s) // numbers, or names from /etc/services (like nft)
		if err != nil {
			return nil, err
		}
		return binaryutil.BigEndian.PutUint16(uint16(p)), nil
	}
	if lo, hi, ok := strings.Cut(v, "-"); ok {
		from, err1 := lookup(lo)
		to, err2 := lookup(hi)
		if err1 == nil && err2 == nil {
			return valRange{from: from, to: to}, nil
		}
	}
	p, err := lookup(v)
	return valRange{from: p, to: p}, err
}

// parseIfname parses a quoted interface name; a trailing '*' matches by prefix (like nft)
func parseIfname(v string) (valRange, error) {
	name, err := strconv.Unquote(v)
	if err != nil {
		return valRange{}, err
	}
	if len(name) >= unix.IFNAMSIZ {
		return valRange{}, fmt.Errorf("interface name %q too long", name)
	}
	prefix, wildcard := strings.CutSuffix(name, "*")
	from, to := make([]byte, unix.IFNAMSIZ), make([]byte, unix.IFNAMSIZ)
	copy(from, prefix)
	copy(to, prefix)
	if !wildcard {
		return valRange{from: from, to: to}, nil
	}
	mask := make([]byte, unix.IFNAMSIZ)
	for i := range to {
		if i < len(prefix) {
			mask[i] = 0xff
		} else {
			to[i] = 0xff
		}
	}
	return valRange{from: from, to: to, mask: mask}, nil
}

// intervalElems converts ranges into interval set elements, merging overlaps (the kernel rejects them)
func intervalElems(ranges []valRange) []nftables.SetElement {
	sort.Slice(ranges, func(i, j int) bool { return bytes.Compare(ranges[i].from, ranges[j].from) < 0 })
	var elems []nftables.SetElement
	for i := 0; i < len(ranges); i++ {
		from, to := ranges[i].from, ranges[i].to
		for i+1 < len(ranges) {
			end, overflow := nextKey(to)
			if !overflow && bytes.Compare(ranges[i+1].from, end) > 0 {
				break
			}
			if bytes.Compare(ranges[i+1].to, to) > 0 {
				to = ranges[i+1].to
			}
			i++
		}
		elems = append(elems, nftables.SetElement{Key: from})
		// interval end is exclusive; omitted when the range reaches the max value
		if end, overflow := nextKey(to); !overflow {
			elems = append(elems, nftables.SetElement{Key: end, IntervalEnd: true})
		}
	}
	return elems
}

// nextKey returns b+1 (big-endian) and whether it overflowed
func nextKey(b []byte) ([]byte, bool) {
	out := append([]byte(nil), b...)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			return out, false
		}
	}
	return out, true
}

func (ne *NetworkPolicyEnforcer) setupQuotaTimer(quotaName string, durationSeconds uint32) {
	if durationSeconds == 0 {
		return
	}

	ne.QuotasLock.Lock()
	// if a timer is already running for this quota, leave it alone
	if _, exists := ne.QuotaTimers[quotaName]; exists {
		ne.QuotasLock.Unlock()
		return
	}
	defer ne.QuotasLock.Unlock()

	ctx, cancel := context.WithCancel(context.Background()) // #nosec G118
	ne.QuotaCancel[quotaName] = cancel

	ticker := time.NewTicker(time.Duration(durationSeconds) * time.Second)
	ne.QuotaTimers[quotaName] = ticker

	// add go routine for quotas
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				// Reset the quota counter (RulesLock serializes use of the shared netlink connection)
				ne.RulesLock.Lock()
				if ctx.Err() != nil { // cancelled while waiting for the lock, e.g. on shutdown
					ne.RulesLock.Unlock()
					return
				}
				_, err := ne.nftConn.ResetObject(&nftables.QuotaObj{Table: &nftables.Table{Family: nftables.TableFamilyINet, Name: "kubearmor"}, Name: quotaName})
				ne.RulesLock.Unlock()
				if err != nil {
					ne.Logger.Warnf("failed to reset nftables quota %s: %v", quotaName, err)
				}
				// Pre-gather all sanitized pod IPs
				ne.EndPointsLock.RLock()
				sanitizedIPs := make([]string, 0, len(ne.EndPoints))
				for ip := range ne.EndPoints {
					sanitizedIPs = append(sanitizedIPs, sanitizeQuotaName(ip))
				}
				ne.EndPointsLock.RUnlock()

				//  log silencer so the user gets alerted on the NEXT breach
				ne.QuotaSilencer.Range(func(key, _ any) bool {
					keyStr := key.(string)
					parts := strings.Split(keyStr, "|")
					if len(parts) >= 4 {
						scope := parts[0]
						targetIP := parts[1]
						policy := parts[2]
						dir := parts[3]

						sanitizedPolicy := sanitizeQuotaName(policy)
						if strings.Contains(quotaName, sanitizedPolicy) && strings.Contains(quotaName, dir) {
							if scope == "pod" {
								sanitizedPod := sanitizeQuotaName(targetIP)
								if strings.Contains(quotaName, sanitizedPod) {
									ne.QuotaSilencer.Delete(key)
								} else {
									// If it doesn't contain the pod IP, check if this is a policy-level quota.
									isPodSpecific := false
									for _, sip := range sanitizedIPs {
										if strings.Contains(quotaName, sip) {
											isPodSpecific = true
											break
										}
									}
									if !isPodSpecific {
										ne.QuotaSilencer.Delete(key)
									}
								}
							} else if scope == "host" {
								// Host policy is global, delete it immediately
								ne.QuotaSilencer.Delete(key)
							}
						}
					}
					return true
				})
			}
		}
	}()
}

// wellKnownPorts maps service names to port numbers.
// Package-level to avoid allocating a new map literal on every resolvePort call.
var wellKnownPorts = map[string]string{"ssh": "22", "http": "80", "https": "443", "dns": "53"}

func resolvePort(port string) string {
	if _, err := strconv.Atoi(port); err == nil {
		return port
	}
	if val, ok := wellKnownPorts[strings.ToLower(port)]; ok {
		return val
	}
	return port
}

// DestroyNetworkPolicyEnforcer Function
func (ne *NetworkPolicyEnforcer) DestroyNetworkPolicyEnforcer() error {
	// skip if Network Policy Enforcer is not active
	if ne == nil {
		return nil
	}

	// ticker and cache cleanup goroutine
	if ne.ticker != nil {
		ne.ticker.Stop()
	}
	select {
	case ne.tickerDone <- true:
	default:
	}

	ne.QuotasLock.Lock()
	for _, t := range ne.QuotaTimers {
		t.Stop()
	}
	for _, cancel := range ne.QuotaCancel {
		cancel()
	}
	ne.QuotasLock.Unlock()

	// nflog listener
	if ne.cancelNflog != nil {
		ne.cancelNflog()
	}

	// cleanup nftables tables and close the lasting connection
	ne.RulesLock.Lock()
	if ne.nftConn != nil {
		for _, family := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6, nftables.TableFamilyINet} {
			t := &nftables.Table{Family: family, Name: "kubearmor"}
			ne.nftConn.AddTable(t) // add first, so the delete doesn't fail if the table doesn't exist
			ne.nftConn.DelTable(t)
		}
		if err := ne.nftConn.Flush(); err != nil {
			ne.Logger.Warnf("failed to delete nftables tables: %v", err)
		}
		if err := ne.nftConn.CloseLasting(); err != nil {
			ne.Logger.Warnf("failed to close nftables connection: %v", err)
		}
	}
	ne.RulesLock.Unlock()

	ne = nil
	return nil
}
