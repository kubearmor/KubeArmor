// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

// Package config is the component responsible for loading KubeArmor configurations
package config

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	"github.com/spf13/viper"

	kg "github.com/kubearmor/KubeArmor/KubeArmor/log"
)

// KubearmorConfig Structure
type KubearmorConfig struct {
	Cluster string // Cluster name to use for feeds
	Host    string // Host name to use for feeds

	GRPC              string // gRPC Port to use
	GRPCHealthPort    string // gRPC Health Port to use
	TLSEnabled        bool   // enable tls
	TLSCertPath       string // tls certification path
	TLSCertProvider   string // tls certificate provider
	LogPath           string // Log file to use
	SELinuxProfileDir string // Directory to store SELinux profiles
	CRISocket         string // Container runtime to use
	NRISocket         string // NRI socket to use
	NRIIndex          string // NRI socket to use
	NRIEnabled        bool   // enable NRI

	Visibility     string // Container visibility to use
	HostVisibility string // Host visibility to use

	EnableIMA bool // Enable/Disable file integrity IMA hash

	Policy     bool // Enable/Disable policy enforcement
	HostPolicy bool // Enable/Disable host policy enforcement
	KVMAgent   bool // Enable/Disable KVM Agent
	K8sEnv     bool // Is k8s env ?

	Debug bool // Enable/Disable KubeArmor debug mode

	DefaultFilePosture         string // Default Enforcement Action in Global File Context
	DefaultNetworkPosture      string // Default Enforcement Action in Global Network Context
	DefaultCapabilitiesPosture string // Default Enforcement Action in Global Capabilities Context

	HostDefaultFilePosture         string // Default Enforcement Action in Global File Context
	HostDefaultNetworkPosture      string // Default Enforcement Action in Global Network Context
	HostDefaultCapabilitiesPosture string // Default Enforcement Action in Global Capabilities Context
	HostDefaultDevicePosture       string // Default Enforcement Action in Global USB Device Conntext

	CoverageTest                bool         // Enable/Disable Coverage Test
	ConfigUntrackedNs           atomic.Value // untracked namespaces
	ConfigApiBlockedAuthorities atomic.Value // API Observer: blocked :authority prefixes (comma-separated)
	ConfigApiExcludedPorts      atomic.Value // API Observer: excluded ports (comma-separated)
	LsmOrder                    []string     // LSM order
	BPFFsPath                   string       // path to the BPF filesystem
	EnforcerAlerts              bool         // policy enforcer
	DefaultPostureLogs          bool         // Enable/Disable Default Posture logs for AppArmor LSM
	InitTimeout                 string       // Timeout for main thread init stages

	SystemMonitor bool // enable system monitor
	StateAgent    bool // enable KubeArmor state agent
	UseOCIHooks   bool

	AlertThrottling   bool  // Enable/Disable Alert Throttling
	MaxAlertPerSec    int32 // Maximum alerts allowed per second
	ThrottleSec       int32 // Number of seconds for which subsequent alerts will be dropped
	AnnotateResources bool  // enable annotations by kubearmor if kubearmor-controller is not present

	ProcFsMount string // path where procfs is hosted

	DropResourceFromProcessLogs bool // optionally drop resource field from process logs

	MachineIDPath string // path to machine-id

	EnableAPIObserver bool // Enable/Disable API Observer for HTTP/gRPC observability

	ApiAllowNamespaces string // API Observer: K8s namespaces to trace (allowlist, comma-separated)
	ApiBlockNamespaces string // API Observer: K8s namespaces to block (blocklist, comma-separated; "host" for host NS)
	ApiObserveLoopback bool   // API Observer: observe loopback (127.0.0.0/8, ::1) traffic (useful on single-VM setups)

	USBDeviceHandler bool // enable USB device observability and enforcement

	MatchArgs bool // enable argument rules for policy

	NetworkPolicyEnforcer bool // enable network policy enforcement

	EnablePprof bool   // enable pprof profiling server
	PprofAddr   string // address for pprof profiling server
}

// GlobalCfg Global configuration for Kubearmor
var GlobalCfg KubearmorConfig

// Config const
const (
	PolicyDir                            string = "/opt/kubearmor/policies/"
	PIDFilePath                          string = "/opt/kubearmor/kubearmor.pid"
	ConfigCluster                        string = "cluster"
	ConfigHost                           string = "host"
	ConfigGRPC                           string = "gRPC"
	ConfigGRPCHealthPort                 string = "gRPCHealthPort"
	ConfigTLSCertPath                    string = "tlsCertPath"
	ConfigTLSCertProvider                string = "tlsCertProvider"
	SelfCertProvider                     string = "self"
	ExternalCertProvider                 string = "external"
	ConfigTLS                            string = "tlsEnabled"
	ConfigLogPath                        string = "logPath"
	ConfigSELinuxProfileDir              string = "seLinuxProfileDir"
	ConfigCRISocket                      string = "criSocket"
	ConfigNRISocket                      string = "nriSocket"
	ConfigNRIIndex                       string = "nriIndex"
	ConfigNRI                            string = "enableNRI"
	ConfigVisibility                     string = "visibility"
	ConfigHostVisibility                 string = "hostVisibility"
	ConfigKubearmorPolicy                string = "enableKubeArmorPolicy"
	ConfigKubearmorHostPolicy            string = "enableKubeArmorHostPolicy"
	ConfigKubearmorVM                    string = "enableKubeArmorVm"
	ConfigDefaultFilePosture             string = "defaultFilePosture"
	ConfigDefaultNetworkPosture          string = "defaultNetworkPosture"
	ConfigDefaultCapabilitiesPosture     string = "defaultCapabilitiesPosture"
	ConfigHostDefaultFilePosture         string = "hostDefaultFilePosture"
	ConfigHostDefaultNetworkPosture      string = "hostDefaultNetworkPosture"
	ConfigHostDefaultCapabilitiesPosture string = "hostDefaultCapabilitiesPosture"
	ConfigHostDefaultDevicePosture       string = "hostDefaultDevicePosture"
	ConfigCoverageTest                   string = "coverageTest"
	ConfigK8sEnv                         string = "k8s"
	ConfigDebug                          string = "debug"
	ConfigUntrackedNs                    string = "untrackedNs"
	ConfigApiBlockedAuthorities          string = "apiBlockedAuthorities"
	ConfigApiExcludedPorts               string = "apiExcludedPorts"
	LsmOrder                             string = "lsm"
	BPFFsPath                            string = "bpfFsPath"
	EnforcerAlerts                       string = "enforcerAlerts"
	ConfigDefaultPostureLogs             string = "defaultPostureLogs"
	ConfigInitTimeout                    string = "initTimeout"
	ConfigSystemMonitor                  string = "enableSystemMonitor"
	ConfigStateAgent                     string = "enableKubeArmorStateAgent"
	ConfigAlertThrottling                string = "alertThrottling"
	ConfigMaxAlertPerSec                 string = "maxAlertPerSec"
	ConfigThrottleSec                    string = "throttleSec"
	ConfigAnnotateResources              string = "annotateResources"
	ConfigProcFsMount                    string = "procfsMount"
	ConfigDropResourceFromProcessLogs    string = "dropResourceFromProcessLogs"
	ConfigMachineIDPath                  string = "machineIDPath"
	UseOCIHooks                          string = "useOCIHooks"
	ConfigEnableIma                      string = "enableIMA"
	ConfigUSBDeviceHandler               string = "enableUSBDeviceHandler"
	ConfigArgMatching                    string = "matchArgs"
	ConfigNetworkPolicyEnforcer          string = "enableNetworkPolicyEnforcer"
	ConfigEnablePprof                    string = "enablePprof"
	ConfigPprofAddr                      string = "pprofAddr"
	ConfigEnableAPIObserver              string = "enableAPIObserver"
	ConfigApiAllowNamespaces             string = "apiAllowNamespaces"
	ConfigApiBlockNamespaces             string = "apiBlockNamespaces"
	ConfigApiObserveLoopback             string = "apiObserveLoopback"
)

func readCmdLineParams() {
	hostname, _ := os.Hostname()
	clusterStr := flag.String(ConfigCluster, "default", "cluster name")
	hostStr := flag.String(ConfigHost, hostname, "host name")

	grpcStr := flag.String(ConfigGRPC, "32767", "gRPC port number")
	grpcHealthStr := flag.String(ConfigGRPCHealthPort, "32766", "gRPC health check port number")
	tlsEnabled := flag.Bool(ConfigTLS, false, "enable tls for secure grpc connection")
	tlsCertsStr := flag.String(ConfigTLSCertPath, "/var/lib/kubearmor/tls", "path to tls ca certificate files ca.crt, ca.crt")
	tlsCertProvider := flag.String(ConfigTLSCertProvider, "self", "source of certificate {self|external}, self: create certificate dynamically, external: provided by some external entity")
	logStr := flag.String(ConfigLogPath, "none", "log file path, {path|stdout|none}")
	seLinuxProfileDirStr := flag.String(ConfigSELinuxProfileDir, "/tmp/kubearmor.selinux", "SELinux profile directory")
	criSocket := flag.String(ConfigCRISocket, "", "path to CRI socket (format: unix:///path/to/file.sock)")
	nriSocket := flag.String(ConfigNRISocket, "", "path to NRI socket (format: /path/to/file.sock)")
	nriIndex := flag.String(ConfigNRIIndex, "99", "NRI plugin index")
	nriEnabled := flag.Bool(ConfigNRI, false, "enable NRI to get events from it")

	visStr := flag.String(ConfigVisibility, "process,file,network,capabilities", "Container Visibility to use [process,file,network,capabilities,none]")
	hostVisStr := flag.String(ConfigHostVisibility, "default", "Host Visibility to use [process,file,network,capabilities,none] (default \"none\" for k8s, \"process,file,network,capabilities\" for VM)")

	policyB := flag.Bool(ConfigKubearmorPolicy, true, "enabling KubeArmorPolicy")
	hostPolicyB := flag.Bool(ConfigKubearmorHostPolicy, false, "enabling KubeArmorHostPolicy")
	kvmAgentB := flag.Bool(ConfigKubearmorVM, false, "enabling KubeArmorVM")
	k8sEnvB := flag.Bool(ConfigK8sEnv, true, "is k8s env?")

	debugB := flag.Bool(ConfigDebug, false, "Enable/Disable pushing KubeArmor debug logs over gRPC. NOTE: Set environment LOG_LEVEL=debug to configure stdout debug logging")

	defaultFilePosture := flag.String(ConfigDefaultFilePosture, "audit", "configuring default enforcement action in global file context {allow|audit|block}")
	defaultNetworkPosture := flag.String(ConfigDefaultNetworkPosture, "audit", "configuring default enforcement action in global network context {allow|audit|block}")
	defaultCapabilitiesPosture := flag.String(ConfigDefaultCapabilitiesPosture, "audit", "configuring default enforcement action in global capability context {allow|audit|block}")

	hostDefaultFilePosture := flag.String(ConfigHostDefaultFilePosture, "audit", "configuring default enforcement action in global file context {allow|audit|block}")
	hostDefaultNetworkPosture := flag.String(ConfigHostDefaultNetworkPosture, "audit", "configuring default enforcement action in global network context {allow|audit|block}")
	hostDefaultCapabilitiesPosture := flag.String(ConfigHostDefaultCapabilitiesPosture, "audit", "configuring default enforcement action in global capability context {allow|audit|block}")
	hostDefaultDevicePosture := flag.String(ConfigHostDefaultDevicePosture, "audit", "configuring default enforcement action in global capability context {allow|audit|block}")

	coverageTestB := flag.Bool(ConfigCoverageTest, false, "enabling CoverageTest")

	untrackedNs := flag.String(ConfigUntrackedNs, "kube-system,kubearmor", "Namespaces which are not being tracked, default untracked:[kube-system, kubearmor]")

	apiBlockedAuthorities := flag.String(ConfigApiBlockedAuthorities, "", "API Observer: comma-separated :authority prefixes to block (e.g. frontend,test-server.default.svc)")
	apiExcludedPorts := flag.String(ConfigApiExcludedPorts, "", "API Observer: comma-separated ports to exclude (e.g. 6443,2379,10250)")

	lsmOrder := flag.String(LsmOrder, "bpf,apparmor,selinux", "lsm preference order to use, available lsms [bpf, apparmor, selinux]")

	bpfFsPath := flag.String(BPFFsPath, "/sys/fs/bpf", "Path to the BPF filesystem to use for storing maps")
	enforcerAlerts := flag.Bool(EnforcerAlerts, true, "ebpf alerts")

	defaultPostureLogs := flag.Bool(ConfigDefaultPostureLogs, true, "Default Posture Alerts (for Apparmor only)")

	initTimeout := flag.String(ConfigInitTimeout, "60s", "Timeout for main thread init stages")

	systemMonitor := flag.Bool(ConfigSystemMonitor, true, "enabling SystemMonitor")

	stateAgent := flag.Bool(ConfigStateAgent, false, "enabling KubeArmor State Agent client")

	alertThrottling := flag.Bool(ConfigAlertThrottling, true, "enabling Alert Throttling")

	maxAlertPerSec := flag.Int(ConfigMaxAlertPerSec, 10, "Maximum alerts allowed per second")

	throttleSec := flag.Int(ConfigThrottleSec, 30, "Time period for which subsequent alerts will be dropped (in sec)")

	annotateResources := flag.Bool(ConfigAnnotateResources, false, "for kubearmor deployment without kubearmor-controller")

	procFsMount := flag.String(ConfigProcFsMount, "/proc", "Path to the BPF filesystem to use for storing maps")

	machineIDPath := flag.String(ConfigMachineIDPath, "/etc/machine-id", "Path to machine-id file")

	useOCIHooks := flag.Bool(UseOCIHooks, false, "Use OCI hooks to get new containers instead of using container runtime socket")

	enableIMA := flag.Bool(ConfigEnableIma, false, "to enable/disable file integrity IMA hash using bpf_file_ima_hash")
	usbDeviceHandler := flag.Bool(ConfigUSBDeviceHandler, false, "Enable USB device observability and enforcement")

	dropResourceFromProcessLogs := flag.Bool(ConfigDropResourceFromProcessLogs, false, "drop resource field from process logs")

	matchArgs := flag.Bool(ConfigArgMatching, true, "enabling Argument matching")

	networkPolicyEnforcer := flag.Bool(ConfigNetworkPolicyEnforcer, true, "Enable network policy enforcement")

	enablePprof := flag.Bool(ConfigEnablePprof, false, "enable pprof profiling server")
	pprofAddr := flag.String(ConfigPprofAddr, "localhost:6060", "address for pprof profiling server")
	enableAPIObserver := flag.Bool(ConfigEnableAPIObserver, false, "enable eBPF-based API Observer for HTTP/gRPC observability")

	apiAllowNamespaces := flag.String(ConfigApiAllowNamespaces, "", "API Observer: comma-separated K8s namespaces to trace (allowlist)")
	apiBlockNamespaces := flag.String(ConfigApiBlockNamespaces, "", "API Observer: comma-separated K8s namespaces to block (blocklist); 'host' for host namespace")
	apiObserveLoopback := flag.Bool(ConfigApiObserveLoopback, false, "API Observer: observe loopback (127.0.0.0/8, ::1) traffic (default false)")

	flags := []string{}
	flag.VisitAll(func(f *flag.Flag) {
		kv := fmt.Sprintf("%s:%v", f.Name, f.Value)
		flags = append(flags, kv)
	})
	kg.Printf("Arguments [%s]", strings.Join(flags, " "))

	flag.Parse()

	viper.SetDefault(ConfigCluster, *clusterStr)
	viper.SetDefault(ConfigHost, *hostStr)

	viper.SetDefault(ConfigGRPC, *grpcStr)
	viper.SetDefault(ConfigGRPCHealthPort, *grpcHealthStr)
	viper.SetDefault(ConfigTLS, *tlsEnabled)
	viper.SetDefault(ConfigTLSCertPath, *tlsCertsStr)
	viper.SetDefault(ConfigTLSCertProvider, *tlsCertProvider)
	viper.SetDefault(ConfigLogPath, *logStr)
	viper.SetDefault(ConfigSELinuxProfileDir, *seLinuxProfileDirStr)
	viper.SetDefault(ConfigCRISocket, *criSocket)
	viper.SetDefault(ConfigNRISocket, *nriSocket)
	viper.SetDefault(ConfigNRIIndex, *nriIndex)
	viper.SetDefault(ConfigNRI, *nriEnabled)

	viper.SetDefault(ConfigVisibility, *visStr)
	viper.SetDefault(ConfigHostVisibility, *hostVisStr)

	viper.SetDefault(ConfigKubearmorPolicy, *policyB)
	viper.SetDefault(ConfigKubearmorHostPolicy, *hostPolicyB)
	viper.SetDefault(ConfigKubearmorVM, *kvmAgentB)
	viper.SetDefault(ConfigK8sEnv, *k8sEnvB)

	viper.SetDefault(ConfigDebug, *debugB)

	viper.SetDefault(ConfigDefaultFilePosture, *defaultFilePosture)
	viper.SetDefault(ConfigDefaultNetworkPosture, *defaultNetworkPosture)
	viper.SetDefault(ConfigDefaultCapabilitiesPosture, *defaultCapabilitiesPosture)

	viper.SetDefault(ConfigHostDefaultFilePosture, *hostDefaultFilePosture)
	viper.SetDefault(ConfigHostDefaultNetworkPosture, *hostDefaultNetworkPosture)
	viper.SetDefault(ConfigHostDefaultCapabilitiesPosture, *hostDefaultCapabilitiesPosture)
	viper.SetDefault(ConfigHostDefaultDevicePosture, *hostDefaultDevicePosture)

	viper.SetDefault(ConfigCoverageTest, *coverageTestB)

	viper.SetDefault(ConfigUntrackedNs, *untrackedNs)
	viper.SetDefault(ConfigApiBlockedAuthorities, *apiBlockedAuthorities)
	viper.SetDefault(ConfigApiExcludedPorts, *apiExcludedPorts)

	viper.SetDefault(LsmOrder, *lsmOrder)

	viper.SetDefault(BPFFsPath, *bpfFsPath)

	viper.SetDefault(EnforcerAlerts, *enforcerAlerts)

	viper.SetDefault(ConfigDefaultPostureLogs, *defaultPostureLogs)

	viper.SetDefault(ConfigInitTimeout, *initTimeout)

	viper.SetDefault(ConfigSystemMonitor, *systemMonitor)

	viper.SetDefault(ConfigStateAgent, *stateAgent)

	viper.SetDefault(ConfigAlertThrottling, *alertThrottling)

	viper.SetDefault(ConfigMaxAlertPerSec, *maxAlertPerSec)

	viper.SetDefault(ConfigThrottleSec, *throttleSec)

	viper.SetDefault(ConfigAnnotateResources, *annotateResources)

	viper.SetDefault(ConfigProcFsMount, *procFsMount)

	viper.SetDefault(ConfigMachineIDPath, *machineIDPath)

	viper.SetDefault(UseOCIHooks, *useOCIHooks)

	viper.SetDefault(ConfigEnableIma, *enableIMA)

	viper.SetDefault(ConfigUSBDeviceHandler, *usbDeviceHandler)

	viper.SetDefault(ConfigDropResourceFromProcessLogs, *dropResourceFromProcessLogs)

	viper.SetDefault(ConfigArgMatching, *matchArgs)

	viper.SetDefault(ConfigNetworkPolicyEnforcer, *networkPolicyEnforcer)

	viper.SetDefault(ConfigEnablePprof, *enablePprof)
	viper.SetDefault(ConfigPprofAddr, *pprofAddr)
	viper.SetDefault(ConfigEnableAPIObserver, *enableAPIObserver)

	viper.SetDefault(ConfigApiAllowNamespaces, *apiAllowNamespaces)
	viper.SetDefault(ConfigApiBlockNamespaces, *apiBlockNamespaces)
	viper.SetDefault(ConfigApiObserveLoopback, *apiObserveLoopback)
}

// LoadConfig Load configuration
func LoadConfig() error {
	// Read configuration from command line
	readCmdLineParams()

	// Read configuration from env var
	// Note that the env var has to be set in uppercase for e.g, CLUSTER=xyz ./kubearmor
	viper.AutomaticEnv()

	// Read configuration from config file
	cfgfile := os.Getenv("KUBEARMOR_CFG")
	if cfgfile == "" {
		cfgfile = "kubearmor.yaml"
	}

	if _, err := os.Stat(cfgfile); err == nil { //#nosec G703
		kg.Printf("setting config from file [%s]", cfgfile)
		viper.SetConfigFile(cfgfile)
		err := viper.ReadInConfig()
		if err != nil {
			return err
		}
	}

	kg.Printf("Configuration [%+v]", GlobalCfg)

	GlobalCfg.Cluster = viper.GetString(ConfigCluster)
	GlobalCfg.Host = viper.GetString(ConfigHost)
	if hostname, err := os.Hostname(); GlobalCfg.Host == "" && err == nil {
		GlobalCfg.Host = strings.Split(hostname, ".")[0]
	}

	GlobalCfg.GRPC = viper.GetString(ConfigGRPC)
	GlobalCfg.GRPCHealthPort = viper.GetString(ConfigGRPCHealthPort)
	GlobalCfg.TLSEnabled = viper.GetBool(ConfigTLS)
	GlobalCfg.TLSCertPath = viper.GetString(ConfigTLSCertPath)
	GlobalCfg.TLSCertProvider = viper.GetString(ConfigTLSCertProvider)
	GlobalCfg.LogPath = viper.GetString(ConfigLogPath)

	GlobalCfg.CRISocket = os.Getenv("CRI_SOCKET")
	if GlobalCfg.CRISocket == "" {
		GlobalCfg.CRISocket = viper.GetString(ConfigCRISocket)
	}

	if GlobalCfg.CRISocket != "" && !strings.HasPrefix(GlobalCfg.CRISocket, "unix://") {
		return fmt.Errorf("CRI socket must start with 'unix://' (%s is invalid)", GlobalCfg.CRISocket)
	}

	GlobalCfg.NRISocket = os.Getenv("NRI_SOCKET")
	if GlobalCfg.NRISocket == "" {
		GlobalCfg.NRISocket = viper.GetString(ConfigNRISocket)
	}
	GlobalCfg.NRIIndex = viper.GetString(ConfigNRIIndex)
	GlobalCfg.NRIEnabled = viper.GetBool(ConfigNRI)

	GlobalCfg.Policy = viper.GetBool(ConfigKubearmorPolicy)
	GlobalCfg.HostPolicy = viper.GetBool(ConfigKubearmorHostPolicy)
	GlobalCfg.KVMAgent = viper.GetBool(ConfigKubearmorVM)
	GlobalCfg.K8sEnv = viper.GetBool(ConfigK8sEnv)

	GlobalCfg.Debug = viper.GetBool(ConfigDebug)

	if GlobalCfg.KVMAgent {
		GlobalCfg.Policy = false
		GlobalCfg.HostPolicy = true
	}

	GlobalCfg.CoverageTest = viper.GetBool(ConfigCoverageTest)

	GlobalCfg.ConfigUntrackedNs.Store(strings.Split(viper.GetString(ConfigUntrackedNs), ","))

	// API Observer authority/port config is loaded via LoadDynamicConfig()
	// so it can be updated at runtime without restart.

	GlobalCfg.LsmOrder = strings.Split(viper.GetString(LsmOrder), ",")

	GlobalCfg.BPFFsPath = viper.GetString(BPFFsPath)

	GlobalCfg.InitTimeout = viper.GetString(ConfigInitTimeout)

	GlobalCfg.StateAgent = viper.GetBool(ConfigStateAgent)

	GlobalCfg.AnnotateResources = viper.GetBool(ConfigAnnotateResources)

	GlobalCfg.ProcFsMount = viper.GetString(ConfigProcFsMount)

	GlobalCfg.MachineIDPath = viper.GetString(ConfigMachineIDPath)

	GlobalCfg.USBDeviceHandler = viper.GetBool(ConfigUSBDeviceHandler)

	GlobalCfg.DropResourceFromProcessLogs = viper.GetBool(ConfigDropResourceFromProcessLogs)

	GlobalCfg.MatchArgs = viper.GetBool(ConfigArgMatching)

	GlobalCfg.SELinuxProfileDir = viper.GetString(ConfigSELinuxProfileDir)

	GlobalCfg.NetworkPolicyEnforcer = viper.GetBool(ConfigNetworkPolicyEnforcer)

	GlobalCfg.EnablePprof = viper.GetBool(ConfigEnablePprof)
	GlobalCfg.PprofAddr = viper.GetString(ConfigPprofAddr)
	GlobalCfg.EnableAPIObserver = viper.GetBool(ConfigEnableAPIObserver)

	// API Observer namespace allow/block and loopback filters are startup-only (require restart to change).
	GlobalCfg.ApiAllowNamespaces = viper.GetString(ConfigApiAllowNamespaces)
	GlobalCfg.ApiBlockNamespaces = viper.GetString(ConfigApiBlockNamespaces)
	GlobalCfg.ApiObserveLoopback = viper.GetBool(ConfigApiObserveLoopback)

	LoadDynamicConfig()

	kg.Printf("Final Configuration [%+v]", GlobalCfg)

	return nil
}

// ParseCSVList splits a comma-separated config string, trims surrounding
// whitespace from each item, and drops empty entries. Always returns a
// non-nil slice so atomic.Value.Store never receives a nil value.
func ParseCSVList(v string) []string {
	if strings.TrimSpace(v) == "" {
		return []string{}
	}
	raw := strings.Split(v, ",")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// LoadDynamicConfig set dynamic configuration which can be updated at runtime without restarting kubearmor
func LoadDynamicConfig() {
	GlobalCfg.DefaultFilePosture = viper.GetString(ConfigDefaultFilePosture)
	GlobalCfg.DefaultNetworkPosture = viper.GetString(ConfigDefaultNetworkPosture)
	GlobalCfg.DefaultCapabilitiesPosture = viper.GetString(ConfigDefaultCapabilitiesPosture)

	GlobalCfg.HostDefaultFilePosture = viper.GetString(ConfigHostDefaultFilePosture)
	GlobalCfg.HostDefaultNetworkPosture = viper.GetString(ConfigHostDefaultNetworkPosture)
	GlobalCfg.HostDefaultCapabilitiesPosture = viper.GetString(ConfigHostDefaultCapabilitiesPosture)
	GlobalCfg.HostDefaultDevicePosture = viper.GetString(ConfigHostDefaultDevicePosture)

	GlobalCfg.Visibility = viper.GetString(ConfigVisibility)
	GlobalCfg.HostVisibility = viper.GetString(ConfigHostVisibility)

	if GlobalCfg.HostVisibility == "default" {
		if GlobalCfg.KVMAgent || (!GlobalCfg.K8sEnv && GlobalCfg.HostPolicy) {
			GlobalCfg.HostVisibility = "process,file,network,capabilities"
		} else { // k8s
			GlobalCfg.HostVisibility = "none"
		}
	}

	GlobalCfg.EnforcerAlerts = viper.GetBool(EnforcerAlerts)
	GlobalCfg.DefaultPostureLogs = viper.GetBool(ConfigDefaultPostureLogs)

	GlobalCfg.AlertThrottling = viper.GetBool(ConfigAlertThrottling)
	GlobalCfg.MaxAlertPerSec = int32(viper.GetInt(ConfigMaxAlertPerSec))
	GlobalCfg.ThrottleSec = int32(viper.GetInt(ConfigThrottleSec))
	GlobalCfg.InitTimeout = viper.GetString(ConfigInitTimeout)

	GlobalCfg.SystemMonitor = viper.GetBool(ConfigSystemMonitor)

	GlobalCfg.StateAgent = viper.GetBool(ConfigStateAgent)

	GlobalCfg.UseOCIHooks = viper.GetBool(UseOCIHooks)

	GlobalCfg.EnableIMA = viper.GetBool(ConfigEnableIma)

	GlobalCfg.USBDeviceHandler = viper.GetBool(ConfigUSBDeviceHandler)

	GlobalCfg.NetworkPolicyEnforcer = viper.GetBool(ConfigNetworkPolicyEnforcer)

	// API Observer: dynamically configurable filters. Always store (including
	// empty slice) so removing or clearing a setting takes effect immediately.
	GlobalCfg.ConfigApiBlockedAuthorities.Store(ParseCSVList(viper.GetString(ConfigApiBlockedAuthorities)))
	GlobalCfg.ConfigApiExcludedPorts.Store(ParseCSVList(viper.GetString(ConfigApiExcludedPorts)))

	kg.Printf("Final Configuration [%+v]", GlobalCfg)
}
