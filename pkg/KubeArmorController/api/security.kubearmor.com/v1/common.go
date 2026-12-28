// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package v1

// +kubebuilder:validation:Minimum:=1
// +kubebuilder:validation:Maximum:=10
type SeverityType int

type NodeSelectorType struct {
	MatchLabels map[string]string `json:"matchLabels,omitempty"`
}

// +kubebuilder:validation:Pattern=^[^\/]+$
type MatchBinType string

// +kubebuilder:validation:Pattern=^\/+.*[^\/]$
// +kubebuilder:validation:MaxLength=200
type MatchPathType string

// +kubebuilder:validation:Pattern=^\/$|^\/.*\/$
type MatchDirectoryType string

// +kubebuilder:validation:Pattern=(^\/+.*[^\/]$)|(^\/$|^\/.*\/$)
type MatchSyscallPathType string

type MatchSourceType struct {
	Path MatchPathType `json:"path,omitempty"`
}

type ProcessPathType struct {
	// +kubebuilder:validation:Optional
	Path MatchPathType `json:"path,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:MaxItems=20
	AllowedArgs []string `json:"allowedArgs,omitempty"`

	// +kubebuilder:validation:Optional
	ExecName MatchBinType `json:"execname,omitempty"`

	// +kubebuilder:validation:Optional
	OwnerOnly bool `json:"ownerOnly,omitempty"`

	// +kubebuilder:validation:Optional
	Pts *bool `json:"pts,omitempty"`

	// +kubebuilder:validation:optional
	FromSource []MatchSourceType `json:"fromSource,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type ProcessDirectoryType struct {
	Directory MatchDirectoryType `json:"dir"`

	// +kubebuilder:validation:Optional
	Recursive bool `json:"recursive,omitempty"`
	// +kubebuilder:validation:Optional
	OwnerOnly bool `json:"ownerOnly,omitempty"`

	// +kubebuilder:validation:Optional
	Pts *bool `json:"pts,omitempty"`

	// +kubebuilder:validation:optional
	FromSource []MatchSourceType `json:"fromSource,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type ProcessPatternType struct {
	Pattern string `json:"pattern"`

	// +kubebuilder:validation:Optional
	OwnerOnly bool `json:"ownerOnly,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type ProcessType struct {
	MatchPaths       []ProcessPathType      `json:"matchPaths,omitempty"`
	MatchDirectories []ProcessDirectoryType `json:"matchDirectories,omitempty"`
	MatchPatterns    []ProcessPatternType   `json:"matchPatterns,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type FilePathType struct {
	Path MatchPathType `json:"path"`

	// +kubebuilder:validation:Optional
	ReadOnly bool `json:"readOnly,omitempty"`
	// +kubebuilder:validation:Optional
	OwnerOnly bool `json:"ownerOnly,omitempty"`
	// +kubebuilder:validation:Optional
	Pts *bool `json:"pts,omitempty"`
	// +kubebuilder:validation:optional
	FromSource []MatchSourceType `json:"fromSource,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type FileDirectoryType struct {
	Directory MatchDirectoryType `json:"dir"`

	// +kubebuilder:validation:Optional
	Recursive bool `json:"recursive,omitempty"`
	// +kubebuilder:validation:Optional
	ReadOnly bool `json:"readOnly,omitempty"`
	// +kubebuilder:validation:Optional
	OwnerOnly bool `json:"ownerOnly,omitempty"`
	// +kubebuilder:validation:Optional
	Pts *bool `json:"pts,omitempty"`
	// +kubebuilder:validation:optional
	FromSource []MatchSourceType `json:"fromSource,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type FilePatternType struct {
	Pattern string `json:"pattern"`

	// +kubebuilder:validation:Optional
	ReadOnly bool `json:"readOnly,omitempty"`
	// +kubebuilder:validation:Optional
	OwnerOnly bool `json:"ownerOnly,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type FileType struct {
	MatchPaths       []FilePathType      `json:"matchPaths,omitempty"`
	MatchDirectories []FileDirectoryType `json:"matchDirectories,omitempty"`
	MatchPatterns    []FilePatternType   `json:"matchPatterns,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

// +kubebuilder:validation:Pattern=(tcp|TCP|udp|UDP|raw|RAW|icmp|ICMP|icmpv6|ICMPV6|sctp|SCTP|stream|STREAM|dgram|DGRAM|rdm|RDM|seqpacket|SEQPACKET|dccp|DCCP|packet|PACKET|all|ALL)$
type MatchNetworkProtocolStringType string

type MatchNetworkProtocolType struct {
	Protocol MatchNetworkProtocolStringType `json:"protocol"`
	// +kubebuilder:validation:Optional
	Pts *bool `json:"pts,omitempty"`
	// +kubebuilder:validation:optional
	FromSource []MatchSourceType `json:"fromSource,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type MatchHostNetworkProtocolType struct {
	Protocol MatchNetworkProtocolStringType `json:"protocol"`
	// +kubebuilder:validation:Optional
	Pts        *bool             `json:"pts,omitempty"`
	FromSource []MatchSourceType `json:"fromSource"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type MatchDNSQueryType struct {
	Domain string `json:"domain"`
	// +kubebuilder:validation:optional
	FromSource []MatchSourceType `json:"fromSource,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type MatchHostDNSQueryType struct {
	Domain string `json:"domain"`
	// +kubebuilder:validation:optional
	FromSource []MatchSourceType `json:"fromSource,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type NetworkType struct {
	MatchProtocols  []MatchNetworkProtocolType `json:"matchProtocols,omitempty"`
	MatchDNSQueries []MatchDNSQueryType        `json:"matchDNSQueries,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type HostNetworkType struct {
	MatchProtocols  []MatchHostNetworkProtocolType `json:"matchProtocols,omitempty"`
	MatchDNSQueries []MatchHostDNSQueryType        `json:"matchDNSQueries,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

// +kubebuilder:validation:Pattern=(chown|dac_override|dac_read_search|fowner|fsetid|kill|setgid|setuid|setpcap|linux_immutable|net_bind_service|net_broadcast|net_admin|net_raw|ipc_lock|ipc_owner|sys_module|sys_rawio|sys_chroot|sys_ptrace|sys_pacct|sys_admin|sys_boot|sys_nice|sys_resource|sys_time|sys_tty_config|mknod|lease|audit_write|audit_control|setfcap|mac_override|mac_admin)$
type MatchCapabilitiesStringType string

type MatchCapabilitiesType struct {
	Capability MatchCapabilitiesStringType `json:"capability"`

	// +kubebuilder:validation:optional
	FromSource []MatchSourceType `json:"fromSource,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type MatchHostCapabilitiesType struct {
	Capability MatchCapabilitiesStringType `json:"capability"`
	FromSource []MatchSourceType           `json:"fromSource"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type CapabilitiesType struct {
	MatchCapabilities []MatchCapabilitiesType `json:"matchCapabilities,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type HostCapabilitiesType struct {
	MatchCapabilities []MatchHostCapabilitiesType `json:"matchCapabilities,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

// +kubebuilder:validation:Enum=Allow;Audit;Block
type ActionType string

// Syscall is a syscall name allowed in syscalls.matchSyscalls and syscalls.matchPaths.
// Only syscalls audited by the eBPF system monitor are accepted.
// +kubebuilder:validation:Enum=rmdir;unlink;unlinkat;chown;fchownat;setuid;setgid;ptrace;mount;umount2
type Syscall string

type SyscallFromSourceType struct {
	Path      MatchPathType `json:"path,omitempty"`
	Dir       string        `json:"dir,omitempty"`
	Recursive bool          `json:"recursive,omitempty"`
}

type SyscallMatchType struct {
	Syscalls   []Syscall               `json:"syscall,omitempty"`
	FromSource []SyscallFromSourceType `json:"fromSource,omitempty"`
}

type SyscallMatchPathType struct {
	Path       MatchSyscallPathType    `json:"path,omitempty"`
	Recursive  bool                    `json:"recursive,omitempty"`
	Syscalls   []Syscall               `json:"syscall,omitempty"`
	FromSource []SyscallFromSourceType `json:"fromSource,omitempty"`
}

type SyscallsType struct {
	MatchSyscalls []SyscallMatchType     `json:"matchSyscalls,omitempty"`
	MatchPaths    []SyscallMatchPathType `json:"matchPaths,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
}

type DeviceMatchType struct {
	Class string `json:"class"`

	// +kubebuilder:validation:optional
	SubClass *int32 `json:"subClass,omitempty"`

	// +kubebuilder:validation:optional
	Protocol *int32 `json:"protocol,omitempty"`

	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Optional
	Level *int32 `json:"level,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type DeviceType struct {
	MatchDevice []DeviceMatchType `json:"matchDevice,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

type PresetName string

type PresetType struct {
	Name PresetName `json:"name,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`
}

const (
	// ProtectEnv Preset
	ProtectEnv PresetName = "protectEnv"
	// FilelessExec Preset
	FilelessExec PresetName = "filelessExec"
	// Exec Preset
	Exec PresetName = "exec"
	// ProtectProc Preset
	ProtectProc PresetName = "protectProc"
)

// IPBlock Structure
type IPBlock struct {
	// +kubebuilder:validation:Required
	CIDR string `json:"cidr"`
}

// NetworkPeer Structure
type NetworkPeer struct {
	// +kubebuilder:validation:Required
	IPBlock *IPBlock `json:"ipBlock,omitempty"`
}

// PortType Structure
type PortType struct {
	// +kubebuilder:validation:Required
	Port string `json:"port"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	EndPort *int32 `json:"endPort,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Enum=TCP;UDP;SCTP;tcp;udp;sctp
	Protocol string `json:"protocol,omitempty"`
}

// IngressType Structure
type IngressType struct {
	From      []NetworkPeer `json:"from,omitempty"`
	Interface []string      `json:"iface,omitempty"`
	Ports     []PortType    `json:"ports,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Pattern=`^[0-9]+(KB|MB|GB|K|M|G)?$`
	// Limit defines the inbound bandwidth quota. Accepts a value with unit suffix:
	// e.g. "500MB", "2GB", "1024KB".
	Limit string `json:"limit,omitempty"`

	// +kubebuilder:validation:Optional
	// Duration defines how often the quota counter is reset.
	// Accepts formats like "2h", "30m", "45s".
	Duration string `json:"duration,omitempty"`

	// +kubebuilder:validation:Optional
	Severity int `json:"severity,omitempty"`

	// +kubebuilder:validation:Optional
	Tags []string `json:"tags,omitempty"`

	// +kubebuilder:validation:Optional
	Message string `json:"message,omitempty"`

	// +kubebuilder:validation:Optional
	Action ActionType `json:"action,omitempty"`
}

// EgressType Structure
type EgressType struct {
	To        []NetworkPeer `json:"to,omitempty"`
	Interface []string      `json:"iface,omitempty"`
	Ports     []PortType    `json:"ports,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Pattern=`^[0-9]+(KB|MB|GB|K|M|G)?$`
	// Limit defines the outbound bandwidth quota. Accepts a value with unit suffix:
	// e.g. "500MB", "2GB", "1024KB". Defaults to GB if no unit is given.
	Limit string `json:"limit,omitempty"`

	// +kubebuilder:validation:Optional
	// Duration defines how often the quota counter is reset.
	// Accepts formats like "2h", "30m", "45s".
	Duration string `json:"duration,omitempty"`

	// +kubebuilder:validation:Optional
	Severity int `json:"severity,omitempty"`

	// +kubebuilder:validation:Optional
	Tags []string `json:"tags,omitempty"`

	// +kubebuilder:validation:Optional
	Message string `json:"message,omitempty"`

	// +kubebuilder:validation:Optional
	Action ActionType `json:"action,omitempty"`
}
