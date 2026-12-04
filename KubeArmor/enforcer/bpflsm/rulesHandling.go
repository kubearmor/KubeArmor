// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package bpflsm

import (
	"errors"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	mon "github.com/kubearmor/KubeArmor/KubeArmor/monitor"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
	"golang.org/x/sys/unix"
)

// Bit Flags for Map Rule Mask
const (
	EXEC      uint16 = 1 << 0
	WRITE     uint16 = 1 << 1
	READ      uint16 = 1 << 2
	OWNER     uint16 = 1 << 3
	DIR       uint16 = 1 << 4
	RECURSIVE uint16 = 1 << 5
	HINT      uint16 = 1 << 6
	DENY      uint16 = 1 << 7
	ARGSET    uint16 = 1 << 8
	PTS       uint16 = 1 << 9
	AUDIT     uint16 = 1 << 10
)

// Data Index for rules
const (
	PROCESS      = 0
	FILE         = 1
	NETWORK      = 0
	CAPABILITIES = 0
)

// values for posture and retval
const (
	AuditPosture = 140
	BlockPosture = 141
)

// Map Key Identifiers for Whitelist/Posture
var (
	PROCWHITELIST   = InnerKey{Path: [200]byte{101}}
	FILEWHITELIST   = InnerKey{Path: [200]byte{102}}
	NETWHITELIST    = InnerKey{Path: [200]byte{103}}
	CAPWHITELIST    = InnerKey{Path: [200]byte{104}}
	DNSNETWHITELIST = InnerKey{Path: [200]byte{105}}
)

// Protocol Identifiers for Network Rules
var protocols = map[string]uint16{
	"ICMP":   1,
	"TCP":    6,
	"UDP":    17,
	"ICMPV6": 58,
	"SCTP":   132,
}

// Socket Type Identifiers for Network Rules
var netType = map[string]uint8{
	"STREAM":    1,
	"DGRAM":     2,
	"RAW":       3,
	"RDM":       4,
	"SEQPACKET": 5,
	"DCCP":      6,
	"PACKET":    10,
}

// Array Keys for Network Rule Keys
const (
	FAMILY   uint16 = 1
	TYPE     uint16 = 2
	PROTOCOL uint16 = 3
)

// Key for mapping capabilities in bpf maps
const capableKey = 200

// RuleList Structure contains all the data required to set rules for a particular container
type RuleList struct {
	ProcessRuleList        map[InnerKey][2]uint16
	FileRuleList           map[InnerKey][2]uint16
	NetworkRuleList        map[InnerKey][2]uint16
	CapabilitiesRuleList   map[InnerKey][2]uint16
	ProcWhiteListPosture   bool
	FileWhiteListPosture   bool
	NetWhiteListPosture    bool
	DNSNetWhiteListPosture bool
	CapWhiteListPosture    bool
	ArgumentsList          map[ArgListKey][]string
}

// Init prepares the RuleList object
func (r *RuleList) Init() {
	r.ProcessRuleList = make(map[InnerKey][2]uint16)
	r.ProcWhiteListPosture = false

	r.FileRuleList = make(map[InnerKey][2]uint16)
	r.FileWhiteListPosture = false

	r.NetworkRuleList = make(map[InnerKey][2]uint16)
	r.NetWhiteListPosture = false

	r.CapabilitiesRuleList = make(map[InnerKey][2]uint16)
	r.CapWhiteListPosture = false

	r.ArgumentsList = make(map[ArgListKey][]string)
}

// insertRule adds a rule to the map, respecting action precedence (Block/Allow > Audit)
func insertRule(idx int, m map[InnerKey][2]uint16, key InnerKey, val [2]uint16) {
	if (val[idx] & AUDIT) != 0 {
		if existingVal, exists := m[key]; exists {
			// If existing rule is Block or Allow (i.e. AUDIT bit not set), do not overwrite
			if (existingVal[idx] & AUDIT) == 0 {
				return
			}
		}
	}
	m[key] = val
}

// buildRuleList compiles policies before they are applied to the BPF maps.
func (be *BPFEnforcer) buildRuleList(id string, securityPolicies []tp.SecurityPolicy) RuleList {

	var newrules RuleList

	newrules.Init()

	// Generate Fresh Rule Set based on Updated Security Policies
	for _, secPolicy := range securityPolicies {

		for _, path := range secPolicy.Spec.Process.MatchPaths {
			var val [2]uint16
			var argKey ArgListKey
			val[PROCESS] = val[PROCESS] | EXEC
			if path.OwnerOnly {
				val[PROCESS] = val[PROCESS] | OWNER
			}
			// process is not allowed from psudo-terminal
			if path.Pts != nil && !*path.Pts {
				val[PROCESS] = val[PROCESS] | PTS
			}
			if len(path.AllowedArgs) > 0 {
				val[PROCESS] = val[PROCESS] | ARGSET
			}
			if len(path.FromSource) == 0 {
				var key InnerKey
				if len(path.ExecName) > 0 {
					copy(key.Path[:], []byte(path.ExecName))
				} else {
					copy(key.Path[:], []byte(path.Path))
				}
				if path.Action == "Allow" {
					newrules.ProcWhiteListPosture = true
					insertRule(PROCESS, newrules.ProcessRuleList, key, val)
				} else if path.Action == "Block" {
					val[PROCESS] = val[PROCESS] | DENY
					insertRule(PROCESS, newrules.ProcessRuleList, key, val)
				} else if path.Action == "Audit" {
					val[PROCESS] = val[PROCESS] | AUDIT
					insertRule(PROCESS, newrules.ProcessRuleList, key, val)
				}
				if len(path.AllowedArgs) > 0 {
					var argList []string
					argKey.InnerKey = key
					argKey.MntNS = be.ContainerMap[id].Key.MntNS
					argKey.PidNS = be.ContainerMap[id].Key.PidNS
					argList = append(argList, path.AllowedArgs...)
					newrules.ArgumentsList[argKey] = argList
				}
				if len(path.AllowedArgs) > 0 {
					var argList []string
					argKey.InnerKey = key
					argKey.MntNS = be.ContainerMap[id].Key.MntNS
					argKey.PidNS = be.ContainerMap[id].Key.PidNS
					argList = append(argList, path.AllowedArgs...)
					newrules.ArgumentsList[argKey] = argList
				}
			} else {
				for _, src := range path.FromSource {
					var key InnerKey
					if len(path.ExecName) > 0 {
						copy(key.Path[:], []byte(path.ExecName))
					} else {
						copy(key.Path[:], []byte(path.Path))
					}
					copy(key.Source[:], []byte(src.Path))
					if path.Action == "Allow" {
						newrules.ProcWhiteListPosture = true
						insertRule(PROCESS, newrules.ProcessRuleList, key, val)
					} else if path.Action == "Block" {
						val[PROCESS] = val[PROCESS] | DENY
						insertRule(PROCESS, newrules.ProcessRuleList, key, val)
					} else if path.Action == "Audit" {
						val[PROCESS] = val[PROCESS] | AUDIT
						insertRule(PROCESS, newrules.ProcessRuleList, key, val)
					}
					var argList []string
					argKey.InnerKey = key
					argKey.MntNS = be.ContainerMap[id].Key.MntNS
					argKey.PidNS = be.ContainerMap[id].Key.PidNS
					argList = append(argList, path.AllowedArgs...)
					newrules.ArgumentsList[argKey] = argList
				}
			}
		}

		for _, dir := range secPolicy.Spec.Process.MatchDirectories {
			var val [2]uint16
			val[PROCESS] = val[PROCESS] | EXEC
			if dir.OwnerOnly {
				val[PROCESS] = val[PROCESS] | OWNER
			}
			if dir.Recursive {
				val[PROCESS] = val[PROCESS] | RECURSIVE
			}
			// process is not allowed from psudo-terminal
			if dir.Pts != nil && !*dir.Pts {
				val[PROCESS] = val[PROCESS] | PTS
			}
			if len(dir.FromSource) == 0 {
				if dir.Action == "Allow" {
					newrules.ProcWhiteListPosture = true
					dirtoMap(PROCESS, dir.Directory, "", newrules.ProcessRuleList, val)

				} else if dir.Action == "Block" {
					val[PROCESS] = val[PROCESS] | DENY
					dirtoMap(PROCESS, dir.Directory, "", newrules.ProcessRuleList, val)
				} else if dir.Action == "Audit" {
					val[PROCESS] = val[PROCESS] | AUDIT
					dirtoMap(PROCESS, dir.Directory, "", newrules.ProcessRuleList, val)
				}
			} else {
				for _, src := range dir.FromSource {
					if dir.Action == "Allow" {
						newrules.ProcWhiteListPosture = true
						dirtoMap(PROCESS, dir.Directory, src.Path, newrules.ProcessRuleList, val)

					} else if dir.Action == "Block" {
						val[PROCESS] = val[PROCESS] | DENY
						dirtoMap(PROCESS, dir.Directory, src.Path, newrules.ProcessRuleList, val)
					} else if dir.Action == "Audit" {
						val[PROCESS] = val[PROCESS] | AUDIT
						dirtoMap(PROCESS, dir.Directory, src.Path, newrules.ProcessRuleList, val)
					}
				}
			}
		}

		for _, path := range secPolicy.Spec.File.MatchPaths {
			var val [2]uint16
			val[FILE] = val[FILE] | READ
			if path.OwnerOnly {
				val[FILE] = val[FILE] | OWNER
			}
			if !path.ReadOnly {
				val[FILE] = val[FILE] | WRITE
			}
			if path.Pts != nil && !*path.Pts {
				val[FILE] = val[FILE] | PTS
			}
			if len(path.FromSource) == 0 {
				var key InnerKey
				copy(key.Path[:], []byte(path.Path))
				if path.Action == "Allow" {
					newrules.FileWhiteListPosture = true
					insertRule(FILE, newrules.FileRuleList, key, val)

				} else if path.Action == "Block" {
					val[FILE] = val[FILE] | DENY
					insertRule(FILE, newrules.FileRuleList, key, val)
				} else if path.Action == "Audit" {
					val[FILE] = val[FILE] | AUDIT
					insertRule(FILE, newrules.FileRuleList, key, val)
				}
			} else {
				for _, src := range path.FromSource {
					var key InnerKey
					copy(key.Path[:], []byte(path.Path))
					copy(key.Source[:], []byte(src.Path))
					if path.Action == "Allow" {
						newrules.FileWhiteListPosture = true
						insertRule(FILE, newrules.FileRuleList, key, val)

					} else if path.Action == "Block" {
						val[FILE] = val[FILE] | DENY
						insertRule(FILE, newrules.FileRuleList, key, val)
					} else if path.Action == "Audit" {
						val[FILE] = val[FILE] | AUDIT
						insertRule(FILE, newrules.FileRuleList, key, val)
					}
				}
			}
		}

		for _, dir := range secPolicy.Spec.File.MatchDirectories {
			var val [2]uint16
			val[FILE] = val[FILE] | READ
			if dir.OwnerOnly {
				val[FILE] = val[FILE] | OWNER
			}
			if !dir.ReadOnly {
				val[FILE] = val[FILE] | WRITE
			}
			if dir.Recursive {
				val[FILE] = val[FILE] | RECURSIVE
			}
			if dir.Pts != nil && !*dir.Pts {
				val[FILE] = val[FILE] | PTS
			}
			if len(dir.FromSource) == 0 {
				if dir.Action == "Allow" {
					newrules.FileWhiteListPosture = true
					dirtoMap(FILE, dir.Directory, "", newrules.FileRuleList, val)

				} else if dir.Action == "Block" {
					val[FILE] = val[FILE] | DENY
					dirtoMap(FILE, dir.Directory, "", newrules.FileRuleList, val)
				} else if dir.Action == "Audit" {
					val[FILE] = val[FILE] | AUDIT
					dirtoMap(FILE, dir.Directory, "", newrules.FileRuleList, val)
				}
			} else {
				for _, src := range dir.FromSource {
					if dir.Action == "Allow" {
						newrules.FileWhiteListPosture = true
						dirtoMap(FILE, dir.Directory, src.Path, newrules.FileRuleList, val)

					} else if dir.Action == "Block" {
						val[FILE] = val[FILE] | DENY
						dirtoMap(FILE, dir.Directory, src.Path, newrules.FileRuleList, val)
					} else if dir.Action == "Audit" {
						val[FILE] = val[FILE] | AUDIT
						dirtoMap(FILE, dir.Directory, src.Path, newrules.FileRuleList, val)
					}
				}
			}
		}

		// handle protocol: all|ALL rules
		handleAllNetworkRule(&secPolicy.Spec.Network.MatchProtocols)

		for _, net := range secPolicy.Spec.Network.MatchProtocols {
			var val [2]uint16
			var key = InnerKey{Path: [200]byte{}, Source: [200]byte{}}
			if val, ok := protocols[strings.ToUpper(net.Protocol)]; ok {
				key.Path[0] = byte(PROTOCOL)
				key.Path[1] = byte(val)
			} else if val, ok := netType[strings.ToUpper(net.Protocol)]; ok {
				key.Path[0] = byte(TYPE)
				key.Path[1] = byte(val)
			}

			if net.Pts != nil && !*net.Pts {
				val[NETWORK] = val[NETWORK] | PTS
			}

			if len(net.FromSource) == 0 {
				if net.Action == "Allow" {
					newrules.NetWhiteListPosture = true
					insertRule(NETWORK, newrules.NetworkRuleList, key, val)

				} else if net.Action == "Block" {
					val[NETWORK] = val[NETWORK] | DENY
					insertRule(NETWORK, newrules.NetworkRuleList, key, val)
				} else if net.Action == "Audit" {
					val[NETWORK] = val[NETWORK] | AUDIT
					insertRule(NETWORK, newrules.NetworkRuleList, key, val)
				}
			} else {
				for _, src := range net.FromSource {
					var source [200]byte
					copy(source[:], []byte(src.Path))
					key.Source = source
					if net.Action == "Allow" {
						newrules.NetWhiteListPosture = true
						insertRule(NETWORK, newrules.NetworkRuleList, key, val)

					} else if net.Action == "Block" {
						val[NETWORK] = val[NETWORK] | DENY
						insertRule(NETWORK, newrules.NetworkRuleList, key, val)
					} else if net.Action == "Audit" {
						val[NETWORK] = val[NETWORK] | AUDIT
						insertRule(NETWORK, newrules.NetworkRuleList, key, val)
					}
				}
			}
		}

		ns := secPolicy.Metadata["namespaceName"]
		for _, dns := range secPolicy.Spec.Network.MatchDNSQueries {
			var val [2]uint16
			// If a user enters a TLD extension with a trailing or preceding dot, remove it.
			dns.Domain = strings.Trim(dns.Domain, ".")
			if len(dns.FromSource) == 0 {
				if dns.Action == "Allow" {
					newrules.DNSNetWhiteListPosture = true
					domaintoMap(NETWORK, dns.Domain, "", ns, newrules.NetworkRuleList, val)
				} else if dns.Action == "Block" {
					val[NETWORK] = val[NETWORK] | DENY
					domaintoMap(NETWORK, dns.Domain, "", ns, newrules.NetworkRuleList, val)
				} else if dns.Action == "Audit" {
					val[NETWORK] = val[NETWORK] | AUDIT
					domaintoMap(NETWORK, dns.Domain, "", ns, newrules.NetworkRuleList, val)
				}
			} else {
				for _, src := range dns.FromSource {
					if dns.Action == "Allow" {
						newrules.DNSNetWhiteListPosture = true
						domaintoMap(NETWORK, dns.Domain, src.Path, ns, newrules.NetworkRuleList, val)
					} else if dns.Action == "Block" {
						val[NETWORK] = val[NETWORK] | DENY
						domaintoMap(NETWORK, dns.Domain, src.Path, ns, newrules.NetworkRuleList, val)
					} else if dns.Action == "Audit" {
						val[NETWORK] = val[NETWORK] | AUDIT
						domaintoMap(NETWORK, dns.Domain, src.Path, ns, newrules.NetworkRuleList, val)
					}
				}
			}
		}

		for _, capab := range secPolicy.Spec.Capabilities.MatchCapabilities {
			var val [2]uint16
			var key = InnerKey{Path: [200]byte{}, Source: [200]byte{}}

			key.Path[0] = capableKey

			// this will support both ( CAP_NET_RAW  and NET_RAW ) format type
			if !strings.Contains(capab.Capability, "cap_") {
				key.Path[1] = mon.CapToCode["CAP_"+strings.ToUpper(capab.Capability)]
			} else {
				key.Path[1] = mon.CapToCode[strings.ToUpper(capab.Capability)]
			}

			if len(capab.FromSource) == 0 {
				if capab.Action == "Allow" {
					newrules.CapWhiteListPosture = true
					insertRule(CAPABILITIES, newrules.CapabilitiesRuleList, key, val)

				} else if capab.Action == "Block" {
					val[CAPABILITIES] = val[CAPABILITIES] | DENY
					insertRule(CAPABILITIES, newrules.CapabilitiesRuleList, key, val)
				} else if capab.Action == "Audit" {
					val[CAPABILITIES] = val[CAPABILITIES] | AUDIT
					insertRule(CAPABILITIES, newrules.CapabilitiesRuleList, key, val)
				}
			} else {
				for _, src := range capab.FromSource {
					var source [200]byte
					copy(source[:], []byte(src.Path))
					key.Source = source
					if capab.Action == "Allow" {
						newrules.CapWhiteListPosture = true
						insertRule(CAPABILITIES, newrules.CapabilitiesRuleList, key, val)

					} else if capab.Action == "Block" {
						val[CAPABILITIES] = val[CAPABILITIES] | DENY
						insertRule(CAPABILITIES, newrules.CapabilitiesRuleList, key, val)
					} else if capab.Action == "Audit" {
						val[CAPABILITIES] = val[CAPABILITIES] | AUDIT
						insertRule(CAPABILITIES, newrules.CapabilitiesRuleList, key, val)
					}

				}
			}
		}
	}

	fuseProcAndFileRules(newrules.ProcessRuleList, newrules.FileRuleList)
	return newrules
}

// UpdateContainerRules updates individual container map with new rules and resolves conflicting rules
func (be *BPFEnforcer) UpdateContainerRules(id string, securityPolicies []tp.SecurityPolicy, defaultPosture tp.DefaultPosture) {
	newrules := be.buildRuleList(id, securityPolicies)

	be.ContainerMapLock.Lock()
	defer be.ContainerMapLock.Unlock()

	// A full rule map fails every remaining Put with E2BIG; report that once per update
	// instead of once per rule, and say what to change.
	var failed putFailures
	defer failed.report(be, id, newrules)

	// Check if Container ID is registered in Map or not
	if _, ok := be.ContainerMap[id]; !ok {
		// It maybe possible that CRI has unregistered the containers but K8s construct still has not sent this update while the policy was being applied,
		// so the need to check if the container is present in the map before we apply policy.
		return
	}

	if be.ContainerMap[id].Map == nil && !(len(newrules.FileRuleList) == 0 && len(newrules.ProcessRuleList) == 0 && len(newrules.NetworkRuleList) == 0 && len(newrules.CapabilitiesRuleList) == 0) {
		// We create the inner map only when we have policies specific to that
		be.Logger.Printf("Creating inner map for %s", id)
		be.CreateContainerInnerMap(id)
	} else if len(newrules.FileRuleList) == 0 && len(newrules.ProcessRuleList) == 0 && len(newrules.NetworkRuleList) == 0 && len(newrules.CapabilitiesRuleList) == 0 {
		// All Policies removed for the container
		be.Logger.Printf("Deleting inner map for %s", id)
		be.DeleteContainerInnerMap(id)
		return
	}

	// Check for differences in Fresh Rules Set and Existing Ruleset
	be.resolveConflictsProcessRules(newrules.ProcessRuleList, be.ContainerMap[id].Rules.ProcessRuleList, be.ContainerMap[id].Map, id, be.ContainerMap[id].Rules.ArgumentsList)
	be.resolveConflicts(newrules.FileWhiteListPosture, be.ContainerMap[id].Rules.FileWhiteListPosture, newrules.FileRuleList, be.ContainerMap[id].Rules.FileRuleList, be.ContainerMap[id].Map)
	be.resolveConflicts(newrules.NetWhiteListPosture, be.ContainerMap[id].Rules.NetWhiteListPosture, newrules.NetworkRuleList, be.ContainerMap[id].Rules.NetworkRuleList, be.ContainerMap[id].Map)
	be.resolveConflicts(newrules.CapWhiteListPosture, be.ContainerMap[id].Rules.CapWhiteListPosture, newrules.CapabilitiesRuleList, be.ContainerMap[id].Rules.CapabilitiesRuleList, be.ContainerMap[id].Map)

	// Update Posture
	if list, ok := be.ContainerMap[id]; ok {
		list.Rules.ProcWhiteListPosture = newrules.ProcWhiteListPosture
		list.Rules.FileWhiteListPosture = newrules.FileWhiteListPosture
		list.Rules.NetWhiteListPosture = newrules.NetWhiteListPosture
		list.Rules.DNSNetWhiteListPosture = newrules.DNSNetWhiteListPosture
		list.Rules.CapWhiteListPosture = newrules.CapWhiteListPosture

		be.ContainerMap[id] = list
	}

	if newrules.ProcWhiteListPosture {
		if defaultPosture.FileAction == "block" {
			if err := be.ContainerMap[id].Map.Put(PROCWHITELIST, [2]uint16{BlockPosture}); err != nil {
				failed.addPosture("PROCWHITELIST", err)
			}
		} else {
			if err := be.ContainerMap[id].Map.Put(PROCWHITELIST, [2]uint16{AuditPosture}); err != nil {
				failed.addPosture("PROCWHITELIST", err)
			}
		}

	} else {
		if err := be.ContainerMap[id].Map.Delete(PROCWHITELIST); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				be.Logger.Err(err.Error())
			}
		}
	}
	for key, val := range newrules.ProcessRuleList {
		be.ContainerMap[id].Rules.ProcessRuleList[key] = val
		if err := be.ContainerMap[id].Map.Put(key, val); err != nil {
			failed.add(err)
		}
	}
	for key, val := range newrules.ArgumentsList {
		be.ContainerMap[id].Rules.ArgumentsList[key] = val
		for _, arg := range val {
			var argKey ArgumentsKey
			argKey.InnerKey = key.InnerKey
			argKey.NsKey = key.NsKey
			copy(argKey.Argument[:], []byte(arg))
			if err := be.BPFArgumentsMap.Put(argKey, uint8(1)); err != nil {
				be.Logger.Errf("error adding allowed args map for container %s: %s", id, err)
			}

		}
	}

	if newrules.FileWhiteListPosture {
		if defaultPosture.FileAction == "block" {
			if err := be.ContainerMap[id].Map.Put(FILEWHITELIST, [2]uint16{BlockPosture}); err != nil {
				failed.addPosture("FILEWHITELIST", err)
			}
		} else {
			if err := be.ContainerMap[id].Map.Put(FILEWHITELIST, [2]uint16{AuditPosture}); err != nil {
				failed.addPosture("FILEWHITELIST", err)
			}
		}
	} else {
		if err := be.ContainerMap[id].Map.Delete(FILEWHITELIST); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				be.Logger.Err(err.Error())
			}
		}
	}
	for key, val := range newrules.FileRuleList {
		be.ContainerMap[id].Rules.FileRuleList[key] = val
		if err := be.ContainerMap[id].Map.Put(key, val); err != nil {
			failed.add(err)
		}
	}

	if newrules.NetWhiteListPosture {

		if defaultPosture.NetworkAction == "block" {
			if err := be.ContainerMap[id].Map.Put(NETWHITELIST, [2]uint16{BlockPosture}); err != nil {
				failed.addPosture("NETWHITELIST", err)
			}
		} else {
			if err := be.ContainerMap[id].Map.Put(NETWHITELIST, [2]uint16{AuditPosture}); err != nil {
				failed.addPosture("NETWHITELIST", err)
			}
		}
	} else {
		if err := be.ContainerMap[id].Map.Delete(NETWHITELIST); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				be.Logger.Err(err.Error())
			}
		}
	}
	if newrules.DNSNetWhiteListPosture {

		if defaultPosture.NetworkAction == "block" {
			if err := be.ContainerMap[id].Map.Put(DNSNETWHITELIST, [2]uint16{BlockPosture}); err != nil {
				failed.addPosture("DNSNETWHITELIST", err)
			}
		} else {
			if err := be.ContainerMap[id].Map.Put(DNSNETWHITELIST, [2]uint16{AuditPosture}); err != nil {
				failed.addPosture("DNSNETWHITELIST", err)
			}
		}
	} else {
		if err := be.ContainerMap[id].Map.Delete(DNSNETWHITELIST); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				be.Logger.Err(err.Error())
			}
		}
	}
	for key, val := range newrules.NetworkRuleList {
		be.ContainerMap[id].Rules.NetworkRuleList[key] = val
		if err := be.ContainerMap[id].Map.Put(key, val); err != nil {
			failed.add(err)
		}
	}
	if newrules.CapWhiteListPosture {
		if defaultPosture.CapabilitiesAction == "block" {
			if err := be.ContainerMap[id].Map.Put(CAPWHITELIST, [2]uint16{BlockPosture}); err != nil {
				failed.addPosture("CAPWHITELIST", err)
			}
		} else {
			if err := be.ContainerMap[id].Map.Put(CAPWHITELIST, [2]uint16{AuditPosture}); err != nil {
				failed.addPosture("CAPWHITELIST", err)
			}
		}
	} else {
		if err := be.ContainerMap[id].Map.Delete(CAPWHITELIST); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				be.Logger.Err(err.Error())
			}
		}
	}
	for key, val := range newrules.CapabilitiesRuleList {
		be.ContainerMap[id].Rules.CapabilitiesRuleList[key] = val
		if err := be.ContainerMap[id].Map.Put(key, val); err != nil {
			failed.add(err)
		}
	}
}

func fuseProcAndFileRules(procList, fileList map[InnerKey][2]uint16) {
	for k, v := range fileList {
		if val, ok := procList[k]; ok {
			v[PROCESS] = val[PROCESS]
			fileList[k] = v
		}
	}
}

func (be *BPFEnforcer) resolveConflicts(_, _ bool, newRuleList, oldRuleList map[InnerKey][2]uint16, cmap *ebpf.Map) {
	// We delete existing elements which are not in the fresh rule set
	for key := range oldRuleList {
		if _, ok := newRuleList[key]; !ok {
			// Delete Element from Container Map
			if err := cmap.Delete(key); err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					be.Logger.Err(err.Error())
				}
			}
			delete(oldRuleList, key)
		}
	}
}
func (be *BPFEnforcer) resolveConflictsProcessRules(newRuleList, oldRuleList map[InnerKey][2]uint16, cmap *ebpf.Map, id string, argListMap map[ArgListKey][]string) {

	// We delete existing elements which are not in the fresh rule set
	for key := range oldRuleList {
		if _, ok := newRuleList[key]; !ok {
			// Delete Element from Container Map
			if err := cmap.Delete(key); err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					be.Logger.Err(err.Error())
				}
			}
			// Deleting Arguments if exists
			delete(oldRuleList, key)
			// deleting the arguments map values
			if len(argListMap) > 0 {
				var argKey ArgListKey
				argKey.InnerKey = key
				argKey.MntNS = be.ContainerMap[id].Key.MntNS
				argKey.PidNS = be.ContainerMap[id].Key.PidNS
				for _, arg := range argListMap[argKey] {
					var bpfArgKey ArgumentsKey
					bpfArgKey.InnerKey = argKey.InnerKey
					bpfArgKey.NsKey = argKey.NsKey
					copy(bpfArgKey.Argument[:], []byte(arg))
					if err := be.BPFArgumentsMap.Delete(bpfArgKey); err != nil {
						be.Logger.Errf("error deleting arguments rules for container %s: %s", id, err)
					}
				}
				delete(argListMap, argKey)
			}

		}
	}

}

// dirtoMap extracts parent directories from the Path Key and adds it as hints in the Container Rule Map
func dirtoMap(idx int, p, src string, m map[InnerKey][2]uint16, val [2]uint16) {
	var key InnerKey
	if src != "" {
		copy(key.Source[:], []byte(src))
	}
	paths := strings.Split(p, "/")

	// Add the directory itself but kernel space would refer it as a file so...
	var pth [200]byte
	copy(pth[:], []byte(strings.Join(paths[0:len(paths)-1], "/")))
	key.Path = pth
	insertRule(idx, m, key, val)

	// Add directory for sub file matching
	copy(key.Path[:], []byte(p))

	val[idx] = val[idx] | DIR
	if oldval, ok := m[key]; ok {
		if oldval[idx]&HINT != 0 {
			val[idx] = val[idx] | HINT
		}
	}
	insertRule(idx, m, key, val)

	for i := 1; i < len(paths)-1; i++ {
		var key InnerKey
		val[idx] = val[idx] & ^DIR // reset DIR mask to false
		val[idx] = val[idx] | HINT
		var hint = strings.Join(paths[0:i], "/") + "/"
		copy(key.Path[:], []byte(hint))
		if src != "" {
			copy(key.Source[:], []byte(src))
		}
		if oldval, ok := m[key]; ok {
			if oldval[idx]&DIR != 0 {
				val[idx] = oldval[idx] | HINT
			}
		}
		insertRule(idx, m, key, val)
	}
}

func domaintoMap(idx int, domain, src, namespace string, m map[InnerKey][2]uint16, val [2]uint16) {
	// K8s cluster search domain suffixes present on every standard cluster.
	// These are injected alongside the exact domain so that the expanded queries
	// sent by the pod resolver are also matched by the existing exact-match BPF code.
	clusterSuffixes := []string{
		"", // exact domain
		".cluster.local",
		".svc.cluster.local",
		".domain.name",
	}
	if namespace != "" {
		clusterSuffixes = append(clusterSuffixes, "."+namespace+".svc.cluster.local")
	}
	for _, suffix := range clusterSuffixes {
		var key InnerKey
		copy(key.Path[:], []byte(domain+suffix))
		if src != "" {
			copy(key.Source[:], []byte(src))
		}
		insertRule(idx, m, key, val)
	}
}

// putFailures counts rule map writes that failed during one UpdateContainerRules call
type putFailures struct {
	n       int
	first   error
	posture []string // whitelist posture keys that failed to load
}

func (p *putFailures) add(err error) {
	if p.n == 0 {
		p.first = err
	}
	p.n++
}

// addPosture records a failed whitelist posture key write. Without that key the
// allowlist's default posture (block/audit) is not applied at all.
func (p *putFailures) addPosture(key string, err error) {
	p.add(err)
	p.posture = append(p.posture, key)
}

// report logs one summary line for the failed writes of an update
func (p *putFailures) report(be *BPFEnforcer, id string, rules RuleList) {
	if p.n == 0 {
		return
	}
	want := ruleMapEntries(rules)
	if len(p.posture) > 0 {
		be.Logger.Warnf("container %s: posture key(s) %s NOT loaded, so the default posture of those allowlists is not applied",
			id, strings.Join(p.posture, ","))
	}
	if errors.Is(p.first, unix.E2BIG) || errors.Is(p.first, unix.ENOSPC) {
		be.Logger.Warnf("container %s: %d of ~%d rule map entries NOT loaded, those rules are not enforced: the map holds %d (%s). "+
			"Raise %s or use fewer, broader rules (each matchDirectories rule also takes one entry per parent directory). First error: %s",
			id, p.n, want, be.InnerMapSpec.MaxEntries, cfg.ConfigMaxRulesPerContainer, cfg.ConfigMaxRulesPerContainer, p.first)
		return
	}
	be.Logger.Warnf("container %s: %d rule map writes failed (~%d entries wanted), those rules are not enforced. First error: %s",
		id, p.n, want, p.first)
}

// ruleMapEntries estimates the entries a rule set needs in the container's inner map
// (process and file rules on the same key share one entry, plus the whitelist posture keys)
func ruleMapEntries(rules RuleList) int {
	keys := make(map[InnerKey]struct{})
	for _, l := range []map[InnerKey][2]uint16{rules.ProcessRuleList, rules.FileRuleList, rules.NetworkRuleList, rules.CapabilitiesRuleList} {
		for k := range l {
			keys[k] = struct{}{}
		}
	}
	n := len(keys)
	for _, on := range []bool{rules.ProcWhiteListPosture, rules.FileWhiteListPosture, rules.NetWhiteListPosture, rules.DNSNetWhiteListPosture, rules.CapWhiteListPosture} {
		if on {
			n++
		}
	}
	return n
}
