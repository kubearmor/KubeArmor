// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package feeder

import (
	"fmt"
	"net"
	"os"
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/kubearmor/KubeArmor/KubeArmor/common"
	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
	pb "github.com/kubearmor/KubeArmor/protobuf"
)

var baseCfg cfg.KubearmorConfig

func cloneConfig() cfg.KubearmorConfig {
	c := baseCfg

	if v := cfg.GlobalCfg.ConfigUntrackedNs.Load(); v != nil {
		c.ConfigUntrackedNs.Store(v)
	}

	if baseCfg.LsmOrder != nil {
		c.LsmOrder = make([]string, len(baseCfg.LsmOrder))
		copy(c.LsmOrder, baseCfg.LsmOrder)
	}

	return c
}

func destroyFeederIfExists(fd *Feeder, t *testing.T) {
	if fd != nil {
		if err := fd.DestroyFeeder(); err != nil {
			t.Logf("Failed to destroy feeder: %v", err)
		}
	}
}

// setup once for this package
func TestMain(m *testing.M) {
	if err := cfg.LoadConfig(); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load configuration: %v\n", err)
		os.Exit(1)
	}
	baseCfg = cfg.GlobalCfg

	exitCode := m.Run()

	os.Exit(exitCode)
}

func TestNewFeeder(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T)
		expectNil bool
	}{
		{
			name: "DefaultConfigSuccess",
			setup: func(t *testing.T) {
				cfg.GlobalCfg = cloneConfig()
				cfg.GlobalCfg.GRPC = "55555"
			},
			expectNil: false,
		},
		{
			name: "WithValidLogPath",
			setup: func(t *testing.T) {
				cfg.GlobalCfg = cloneConfig()
				cfg.GlobalCfg.GRPC = "55555"

				tmpFile, err := os.CreateTemp("", "feeder-log-*.log")
				if err != nil {
					t.Fatalf("Failed to create temp log file: %v", err)
				}
				logPath := tmpFile.Name()
				cfg.GlobalCfg.LogPath = logPath

				tmpFile.Close()

				t.Cleanup(func() {
					if err := os.Remove(logPath); err != nil {
						t.Logf("Failed to delete temp log file: %v", err)
					}
				})
			},
			expectNil: false,
		},
		{
			name: "WithInvalidLogPath",
			setup: func(t *testing.T) {
				cfg.GlobalCfg = cloneConfig()
				cfg.GlobalCfg.GRPC = "55555"
				// directory cannot be opened as file
				dir := t.TempDir()
				cfg.GlobalCfg.LogPath = dir
			},
			expectNil: true,
		},
		{
			name: "TLSCredentialsFailure",
			setup: func(t *testing.T) {
				cfg.GlobalCfg = cloneConfig()
				cfg.GlobalCfg.TLSEnabled = true
				cfg.GlobalCfg.GRPC = "55555"
				cfg.GlobalCfg.TLSCertPath = "/invalid/cert.pem"
			},
			expectNil: true,
		},
		{
			name: "GRPCPortInUseFailure",
			setup: func(t *testing.T) {
				cfg.GlobalCfg = cloneConfig()

				listener, err := net.Listen("tcp", ":0")
				if err != nil {
					t.Fatalf("Failed to bind test port: %v", err)
				}
				addr := listener.Addr().(*net.TCPAddr)

				cfg.GlobalCfg.GRPC = strconv.Itoa(addr.Port)

				t.Cleanup(func() {
					listener.Close()
				})
			},
			expectNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setup(t)

			node := tp.Node{}
			nodeLock := new(sync.RWMutex)

			feeder := NewFeeder(&node, &nodeLock)
			defer destroyFeederIfExists(feeder, t)

			if tt.expectNil && feeder != nil {
				t.Fatalf("expected feeder to be nil")
			}

			if !tt.expectNil && feeder == nil {
				t.Fatalf("expected feeder to be created")
			}
		})
	}
}

func TestEventStructs_AddAndRemove(t *testing.T) {
	tests := []struct {
		name       string
		addFunc    func(*EventStructs, string, int) (string, any)
		removeFunc func(*EventStructs, string)
		getLen     func(*EventStructs) int
	}{
		{
			name: "AddRemoveMsgStruct",
			addFunc: func(es *EventStructs, filter string, size int) (string, any) {
				return es.AddMsgStruct(filter, size)
			},
			removeFunc: func(es *EventStructs, uid string) {
				es.RemoveMsgStruct(uid)
			},
			getLen: func(es *EventStructs) int {
				return len(es.MsgStructs)
			},
		},
		{
			name: "AddRemoveAlertStruct",
			addFunc: func(es *EventStructs, filter string, size int) (string, any) {
				return es.AddAlertStruct(filter, size)
			},
			removeFunc: func(es *EventStructs, uid string) {
				es.RemoveAlertStruct(uid)
			},
			getLen: func(es *EventStructs) int {
				return len(es.AlertStructs)
			},
		},
		{
			name: "AddRemoveLogStruct",
			addFunc: func(es *EventStructs, filter string, size int) (string, any) {
				return es.AddLogStruct(filter, size)
			},
			removeFunc: func(es *EventStructs, uid string) {
				es.RemoveLogStruct(uid)
			},
			getLen: func(es *EventStructs) int {
				return len(es.LogStructs)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			es := &EventStructs{
				MsgStructs:   make(map[string]EventStruct[pb.Message]),
				AlertStructs: make(map[string]EventStruct[pb.Alert]),
				LogStructs:   make(map[string]EventStruct[pb.Log]),
			}

			uid, ch := tt.addFunc(es, "test-filter", 5)
			if uid == "" {
				t.Fatalf("expected non-empty uid")
			}
			if ch == nil {
				t.Fatalf("expected non-nil channel")
			}

			if got := tt.getLen(es); got != 1 {
				t.Fatalf("expected 1 entry, got %d", got)
			}

			tt.removeFunc(es, uid)
			if got := tt.getLen(es); got != 0 {
				t.Fatalf("expected 0 entries after remove, got %d", got)
			}
		})
	}
}

func TestMarshalVisibilityLog(t *testing.T) {
	// example visibility log - hostname field excluded since it is set
	// in the feeder and this test just checks marshaling
	visibilityLog := tp.Log{
		ClusterName:       "default",
		Type:              "HostLog",
		Source:            "/usr/bin/dockerd",
		Resource:          "/usr/bin/runc --version",
		Operation:         "Process",
		Data:              "syscall=SYS_EXECVE",
		Result:            "Passed",
		HostPID:           193088,
		HostPPID:          914,
		PID:               193088,
		PPID:              914,
		ParentProcessName: "/usr/bin/dockerd",
		ProcessName:       "/usr/bin/runc",
		ExecEvent:         tp.ExecEvent{},
	}

	expectedMarshaledLog := &pb.Log{
		ClusterName:       "default",
		Type:              "HostLog",
		Source:            "/usr/bin/dockerd",
		Resource:          "/usr/bin/runc --version",
		Operation:         "Process",
		Data:              "syscall=SYS_EXECVE",
		Result:            "Passed",
		HostPID:           193088,
		HostPPID:          914,
		PID:               193088,
		PPID:              914,
		ParentProcessName: "/usr/bin/dockerd",
		ProcessName:       "/usr/bin/runc",
		ExecEvent:         &pb.ExecEvent{},
	}

	t.Run("WithResource", func(t *testing.T) {
		originalDropResource := cfg.GlobalCfg.DropResourceFromProcessLogs
		defer func() { cfg.GlobalCfg.DropResourceFromProcessLogs = originalDropResource }()
		cfg.GlobalCfg.DropResourceFromProcessLogs = false

		marshaledLog := MarshalVisibilityLog(visibilityLog)
		if !reflect.DeepEqual(marshaledLog, expectedMarshaledLog) {
			t.Errorf("[FAIL] Expected marshaled log: %+v\nGot: %+v", expectedMarshaledLog, marshaledLog)
		}
	})

	t.Run("WithoutResource", func(t *testing.T) {
		originalDropResource := cfg.GlobalCfg.DropResourceFromProcessLogs
		defer func() { cfg.GlobalCfg.DropResourceFromProcessLogs = originalDropResource }()
		cfg.GlobalCfg.DropResourceFromProcessLogs = true

		expectedWithoutResource := &pb.Log{}
		*expectedWithoutResource = *expectedMarshaledLog
		expectedWithoutResource.Resource = ""

		marshaledLog := MarshalVisibilityLog(visibilityLog)
		if !reflect.DeepEqual(marshaledLog, expectedWithoutResource) {
			t.Errorf("[FAIL] Expected marshaled log: %+v\nGot: %+v", expectedWithoutResource, marshaledLog)
		}
	})
}

func TestAlertThrottlingAppArmor(t *testing.T) {
	cfg.GlobalCfg = cloneConfig()
	cfg.GlobalCfg.GRPC = "55556"
	cfg.GlobalCfg.LogPath = "none"
	cfg.GlobalCfg.AlertThrottling = true
	cfg.GlobalCfg.MaxAlertPerSec = 3
	cfg.GlobalCfg.ThrottleSec = 30
	cfg.GlobalCfg.DefaultPostureLogs = true

	node := tp.Node{NodeName: "ubuntu-apparmor-node"}
	nodeLock := new(sync.RWMutex)

	fd := NewFeeder(&node, &nodeLock)
	if fd == nil {
		t.Fatalf("expected feeder to be created")
	}
	defer destroyFeederIfExists(fd, t)

	fd.UpdateEnforcer("AppArmor")
	containerID := "test-container-123"
	fd.ContainerNsKeyLock.Lock()
	fd.ContainerNsKey[containerID] = common.OuterKey{PidNs: 1001, MntNs: 2002}
	fd.ContainerNsKeyLock.Unlock()

	alertUID, alertCh := fd.EventStructs.AddAlertStruct("", 100)
	defer fd.EventStructs.RemoveAlertStruct(alertUID)
	logUID, logCh := fd.EventStructs.AddLogStruct("", 100)
	defer fd.EventStructs.RemoveLogStruct(logUID)

	// 1. Unmatched AppArmor / DAC failed syscalls (no KubeArmor policy) -> ContainerLog telemetry, zero alerts or AlertThreshold
	for i := 0; i < 10; i++ {
		fd.PushLog(tp.Log{
			ContainerID:              containerID,
			NamespaceName:            "default",
			PodName:                  "test-pod",
			Operation:                "File",
			Resource:                 "/etc/shadow",
			Source:                   "/usr/bin/python3",
			ProcessName:              "/usr/bin/python3",
			Result:                   "Permission denied",
			FileVisibilityEnabled:    true,
			ProcessVisibilityEnabled: true,
		})
	}

	if gotAlerts := len(alertCh); gotAlerts != 0 {
		t.Fatalf("expected 0 alerts for unmatched AppArmor telemetry, got %d", gotAlerts)
	}
	if gotLogs := len(logCh); gotLogs != 10 {
		t.Fatalf("expected 10 telemetry logs, got %d", gotLogs)
	}

	// 2. DefaultPosture events (when an Allow policy exists and non-allowed files are blocked by default posture)
	//    must NOT trigger AlertThreshold throttling.
	allowEndpoint := tp.EndPoint{
		NamespaceName: "default",
		EndPointName:  "test-pod",
		PolicyEnabled: tp.KubeArmorPolicyEnabled,
		SecurityPolicies: []tp.SecurityPolicy{
			{
				Metadata: map[string]string{
					"namespaceName": "default",
					"policyName":    "ksp-allow-app",
				},
				Spec: tp.SecuritySpec{
					Action: "Allow",
					File: tp.FileType{
						MatchPaths: []tp.FilePathType{
							{
								Path:   "/app/allowed.txt",
								Action: "Allow",
							},
						},
					},
				},
			},
		},
	}
	fd.UpdateSecurityPolicies("ADDED", allowEndpoint)

	for i := 0; i < 6; i++ {
		fd.PushLog(tp.Log{
			ContainerID:   containerID,
			NamespaceName: "default",
			PodName:       "test-pod",
			Operation:     "File",
			Resource:      "/etc/shadow",
			Source:        "/usr/bin/cat /etc/shadow",
			ProcessName:   "/usr/bin/cat",
			Result:        "Permission denied",
			PolicyEnabled: tp.KubeArmorPolicyEnabled,
		})
	}

	if gotAlerts := len(alertCh); gotAlerts != 6 {
		t.Fatalf("expected all 6 DefaultPosture events without throttling, got %d", gotAlerts)
	}
	for i := 0; i < 6; i++ {
		a := <-alertCh
		if a.Operation == "AlertThreshold" || a.Type == "SystemEvent" {
			t.Fatalf("unexpected AlertThreshold generated for DefaultPosture event %d", i)
		}
	}

	// 3. Explicit AppArmor policy violation -> first MaxAlertPerSec (3) alerts pass as MatchedPolicy,
	//    4th becomes SystemEvent (AlertThreshold) with PolicyName and Enforcer preserved, 5th+ are dropped.
	endPoint := tp.EndPoint{
		NamespaceName: "default",
		EndPointName:  "test-pod",
		PolicyEnabled: tp.KubeArmorPolicyEnabled,
		SecurityPolicies: []tp.SecurityPolicy{
			{
				Metadata: map[string]string{
					"namespaceName": "default",
					"policyName":    "ksp-block-shadow",
				},
				Spec: tp.SecuritySpec{
					Action: "Block",
					File: tp.FileType{
						MatchPaths: []tp.FilePathType{
							{
								Path:   "/etc/shadow",
								Action: "Block",
							},
						},
					},
				},
			},
		},
	}
	fd.UpdateSecurityPolicies("ADDED", endPoint)

	for i := 0; i < 6; i++ {
		fd.PushLog(tp.Log{
			ContainerID:   containerID,
			NamespaceName: "default",
			PodName:       "test-pod",
			Operation:     "File",
			Resource:      "/etc/shadow",
			Source:        "/usr/bin/cat /etc/shadow",
			ProcessName:   "/usr/bin/cat",
			Result:        "Permission denied",
			PolicyEnabled: tp.KubeArmorPolicyEnabled,
			PID:           1234,
			PPID:          1,
			UID:           1000,
		})
	}

	// Expect 3 MatchedPolicy alerts + 1 SystemEvent (AlertThreshold) = 4 total alerts (5th and 6th dropped)
	if gotAlerts := len(alertCh); gotAlerts != 4 {
		t.Fatalf("expected 4 alerts (3 MatchedPolicy + 1 AlertThreshold), got %d", gotAlerts)
	}

	for i := 0; i < 3; i++ {
		a := <-alertCh
		if a.Type != "MatchedPolicy" || a.PolicyName != "ksp-block-shadow" || a.Enforcer != "AppArmor" {
			t.Fatalf("alert %d: unexpected fields: Type=%s PolicyName=%s Enforcer=%s", i, a.Type, a.PolicyName, a.Enforcer)
		}
	}

	throttleAlert := <-alertCh
	if throttleAlert.Type != "SystemEvent" || throttleAlert.Operation != "AlertThreshold" {
		t.Fatalf("expected 4th alert to be SystemEvent/AlertThreshold, got Type=%s Operation=%s", throttleAlert.Type, throttleAlert.Operation)
	}
	if throttleAlert.PolicyName != "ksp-block-shadow" || throttleAlert.Enforcer != "AppArmor" {
		t.Fatalf("expected AlertThreshold to preserve PolicyName='ksp-block-shadow' and Enforcer='AppArmor', got PolicyName=%q Enforcer=%q", throttleAlert.PolicyName, throttleAlert.Enforcer)
	}
}

func TestHostAndNetworkPolicyCoexistence(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()

	cfg.GlobalCfg = cloneConfig()
	cfg.GlobalCfg.GRPC = port
	cfg.GlobalCfg.LogPath = "none"
	cfg.GlobalCfg.Host = "test-node"

	node := tp.Node{NodeName: "test-node", PolicyEnabled: tp.KubeArmorPolicyEnabled}
	nodeLock := new(sync.RWMutex)
	fd := NewFeeder(&node, &nodeLock)
	if fd == nil {
		t.Fatalf("expected feeder to be created")
	}
	defer destroyFeederIfExists(fd, t)

	hostPolicies := []tp.HostSecurityPolicy{{
		Metadata: map[string]string{"policyName": "hsp-block-whoami"},
		Spec: tp.HostSecuritySpec{
			Action: "Block",
			Process: tp.ProcessType{
				MatchPaths: []tp.ProcessPathType{{
					Path:     "/usr/bin/whoami",
					Action:   "Block",
					Severity: 5,
					Tags:     []string{"host"},
					Message:  "whoami blocked",
				}},
			},
		},
	}}
	netPolicies := []tp.NetworkSecurityPolicy{{
		Metadata: map[string]string{"policyName": "nsp-audit-egress"},
		Spec: tp.NetworkSecuritySpec{
			Action: "Audit",
			Egress: []tp.EgressType{{
				Action:   "Audit",
				Severity: 7,
				Tags:     []string{"net"},
				Message:  "egress audited",
			}},
		},
	}}

	hostLog := tp.Log{
		Operation:     "Process",
		Resource:      "/usr/bin/whoami",
		Source:        "/bin/bash",
		ProcessName:   "/usr/bin/whoami",
		Result:        "Permission denied",
		PolicyEnabled: tp.KubeArmorPolicyEnabled,
	}
	netLog := tp.Log{
		Type:          "MatchedPolicy",
		PolicyName:    "nsp-audit-egress",
		Operation:     "NetworkFirewall",
		Resource:      "nsp-audit-egress OUTPUT Audit",
		Result:        "Passed",
		PolicyEnabled: tp.KubeArmorPolicyEnabled,
	}

	assertHostMatched := func(step string) {
		t.Helper()
		got := fd.UpdateMatchedPolicy(hostLog)
		if got.Type != "MatchedHostPolicy" || got.PolicyName != "hsp-block-whoami" || got.Severity != "5" || got.Tags != "host" || got.Message != "whoami blocked" {
			t.Fatalf("%s: unexpected host alert: %+v", step, got)
		}
	}
	assertHostCleared := func(step string) {
		t.Helper()
		got := fd.UpdateMatchedPolicy(hostLog)
		if got.Type != "" || got.PolicyName != "" || got.Severity != "" || got.Tags != "" || got.Message != "" {
			t.Fatalf("%s: expected host alert to be cleared, got: %+v", step, got)
		}
	}
	assertNetMatched := func(step, severity, tags, message string) {
		t.Helper()
		got := fd.UpdateMatchedPolicy(netLog)
		if got.Type != "MatchedHostPolicy" || got.PolicyName != "nsp-audit-egress" || got.Severity != severity || got.Tags != tags || got.Message != message {
			t.Fatalf("%s: unexpected network alert: %+v", step, got)
		}
	}
	assertNetFirst := func(step string) {
		t.Helper()
		policies := fd.SecurityPolicies[node.NodeName].Policies
		if len(policies) != 2 || policies[0].Operation != "NetworkFirewall" || policies[1].Operation != "Process" {
			t.Fatalf("%s: expected [NetworkFirewall Process], got %+v", step, policies)
		}
	}

	// 1. Apply HostPolicy, then NetworkPolicy: both must remain active with NetworkFirewall first.
	fd.UpdateHostSecurityPolicies("UPDATED", hostPolicies)
	assertHostMatched("host applied")
	fd.UpdateNetworkSecurityPolicies("UPDATED", netPolicies)
	assertNetFirst("host then network")
	assertHostMatched("network applied")
	assertNetMatched("network applied", "7", "net", "egress audited")

	// Re-applying must replace in place without duplicating entries.
	fd.UpdateHostSecurityPolicies("UPDATED", hostPolicies)
	fd.UpdateNetworkSecurityPolicies("UPDATED", netPolicies)
	assertNetFirst("host+network re-applied")
	assertHostMatched("host+network re-applied")
	assertNetMatched("host+network re-applied", "7", "net", "egress audited")

	// Modifying each policy must replace stale metadata without disturbing the other side.
	modifiedHost := []tp.HostSecurityPolicy{{
		Metadata: map[string]string{"policyName": "hsp-block-whoami"},
		Spec: tp.HostSecuritySpec{
			Action: "Block",
			Process: tp.ProcessType{
				MatchPaths: []tp.ProcessPathType{{
					Path:     "/usr/bin/whoami",
					Action:   "Block",
					Severity: 8,
					Tags:     []string{"host-v2"},
					Message:  "whoami updated",
				}},
			},
		},
	}}
	modifiedNet := []tp.NetworkSecurityPolicy{{
		Metadata: map[string]string{"policyName": "nsp-audit-egress"},
		Spec: tp.NetworkSecuritySpec{
			Action: "Audit",
			Egress: []tp.EgressType{{
				Action:   "Audit",
				Severity: 9,
				Tags:     []string{"net-v2"},
				Message:  "egress updated",
			}},
		},
	}}
	fd.UpdateHostSecurityPolicies("UPDATED", modifiedHost)
	assertNetFirst("host modified")
	if got := fd.UpdateMatchedPolicy(hostLog); got.Type != "MatchedHostPolicy" || got.Severity != "8" || got.Tags != "host-v2" || got.Message != "whoami updated" {
		t.Fatalf("host modified: expected updated metadata, got %+v", got)
	}
	assertNetMatched("host modified", "7", "net", "egress audited")

	fd.UpdateNetworkSecurityPolicies("UPDATED", modifiedNet)
	assertNetFirst("network modified")
	if got := fd.UpdateMatchedPolicy(hostLog); got.Type != "MatchedHostPolicy" || got.Severity != "8" || got.Tags != "host-v2" || got.Message != "whoami updated" {
		t.Fatalf("network modified: expected host metadata preserved, got %+v", got)
	}
	assertNetMatched("network modified", "9", "net-v2", "egress updated")

	// Restore baseline policies for clear/delete checks.
	fd.UpdateHostSecurityPolicies("UPDATED", hostPolicies)
	fd.UpdateNetworkSecurityPolicies("UPDATED", netPolicies)

	// 2. Clearing NetworkPolicy via empty UPDATED (also triggered on pod events) must keep HostPolicy and drop stale NetworkPolicy metadata.
	fd.UpdateNetworkSecurityPolicies("UPDATED", nil)
	if got := len(fd.SecurityPolicies[node.NodeName].Policies); got != 1 {
		t.Fatalf("network cleared: expected 1 policy left, got %d", got)
	}
	assertHostMatched("network cleared")
	assertNetMatched("network cleared", "", "", "")

	// 3. Clearing HostPolicy via empty UPDATED must keep NetworkPolicy metadata and drop HostPolicy.
	fd.UpdateNetworkSecurityPolicies("UPDATED", netPolicies)
	fd.UpdateHostSecurityPolicies("UPDATED", nil)
	if got := len(fd.SecurityPolicies[node.NodeName].Policies); got != 1 {
		t.Fatalf("host cleared: expected 1 policy left, got %d", got)
	}
	assertHostCleared("host cleared")
	assertNetMatched("host cleared", "7", "net", "egress audited")

	// 4. Direct DELETED calls must only drop their own policy type.
	fd.UpdateHostSecurityPolicies("UPDATED", hostPolicies)
	fd.UpdateHostSecurityPolicies("DELETED", nil)
	if got := len(fd.SecurityPolicies[node.NodeName].Policies); got != 1 {
		t.Fatalf("host DELETED: expected 1 policy left, got %d", got)
	}
	assertHostCleared("host DELETED")
	assertNetMatched("host DELETED", "7", "net", "egress audited")

	fd.UpdateHostSecurityPolicies("UPDATED", hostPolicies)
	fd.UpdateNetworkSecurityPolicies("DELETED", nil)
	if got := len(fd.SecurityPolicies[node.NodeName].Policies); got != 1 {
		t.Fatalf("network DELETED: expected 1 policy left, got %d", got)
	}
	assertHostMatched("network DELETED")
	assertNetMatched("network DELETED", "", "", "")

	// 5. Removing the last remaining policy must remove the map key.
	fd.UpdateHostSecurityPolicies("DELETED", nil)
	if _, ok := fd.SecurityPolicies[node.NodeName]; ok {
		t.Fatalf("expected node key %q to be deleted when both policy types are empty", node.NodeName)
	}

	// 6. Concurrent updates, deletes, and matching must be race-free and converge cleanly.
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			fd.UpdateHostSecurityPolicies("UPDATED", hostPolicies)
			fd.UpdateHostSecurityPolicies("DELETED", nil)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			fd.UpdateNetworkSecurityPolicies("UPDATED", netPolicies)
			fd.UpdateNetworkSecurityPolicies("DELETED", nil)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = fd.UpdateMatchedPolicy(hostLog)
			_ = fd.UpdateMatchedPolicy(netLog)
		}
	}()
	wg.Wait()

	fd.UpdateHostSecurityPolicies("UPDATED", hostPolicies)
	fd.UpdateNetworkSecurityPolicies("UPDATED", netPolicies)
	assertNetFirst("after concurrent updates")
	assertHostMatched("after concurrent updates")
	assertNetMatched("after concurrent updates", "7", "net", "egress audited")
}

func TestHostAndNetworkPolicyDefaultPostureOrdering(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()

	cfg.GlobalCfg = cloneConfig()
	cfg.GlobalCfg.GRPC = port
	cfg.GlobalCfg.LogPath = "none"
	cfg.GlobalCfg.Host = "test-node-posture"
	cfg.GlobalCfg.DefaultNetworkPosture = "audit"

	node := tp.Node{
		NodeName:                 "test-node-posture",
		PolicyEnabled:            tp.KubeArmorPolicyEnabled,
		NetworkVisibilityEnabled: false,
	}
	nodeLock := new(sync.RWMutex)
	fd := NewFeeder(&node, &nodeLock)
	if fd == nil {
		t.Fatalf("expected feeder to be created")
	}
	defer destroyFeederIfExists(fd, t)

	hostAllowUDP := []tp.HostSecurityPolicy{{
		Metadata: map[string]string{"policyName": "hsp-allow-udp"},
		Spec: tp.HostSecuritySpec{
			Action: "Allow",
			Network: tp.NetworkType{
				MatchProtocols: []tp.NetworkProtocolType{{
					Protocol: "udp",
					Action:   "Allow",
				}},
			},
		},
	}}
	netAudit := []tp.NetworkSecurityPolicy{{
		Metadata: map[string]string{"policyName": "nsp-audit-egress"},
		Spec: tp.NetworkSecuritySpec{
			Action: "Audit",
			Egress: []tp.EgressType{{
				Action:   "Audit",
				Severity: 7,
				Tags:     []string{"net"},
				Message:  "egress audited",
			}},
		},
	}}
	tcpBlockedLog := tp.Log{
		Operation:     "Network",
		Resource:      "protocol=TCP type=SOCK_STREAM",
		Source:        "/usr/bin/curl http://example.com",
		ProcessName:   "/usr/bin/curl",
		Result:        "Permission denied",
		PolicyEnabled: tp.KubeArmorPolicyEnabled,
	}
	tcpPassedLog := tp.Log{
		Operation:     "Network",
		Resource:      "protocol=TCP type=SOCK_STREAM",
		Source:        "/usr/bin/curl http://example.com",
		ProcessName:   "/usr/bin/curl",
		Result:        "Passed",
		PolicyEnabled: tp.KubeArmorPolicyAudited,
	}

	assertPosture := func(step string, log tp.Log, wantAction string) {
		t.Helper()
		got := fd.UpdateMatchedPolicy(log)
		if got.Type != "MatchedHostPolicy" || got.PolicyName != "DefaultPosture" || got.Action != wantAction || got.Enforcer != "eBPF Monitor" {
			t.Fatalf("%s: expected DefaultPosture/%s, got %+v", step, wantAction, got)
		}
		policies := fd.SecurityPolicies[node.NodeName].Policies
		if len(policies) != 2 || policies[0].Operation != "NetworkFirewall" || policies[1].Operation != "Network" {
			t.Fatalf("%s: expected [NetworkFirewall Network], got %+v", step, policies)
		}
	}

	// Allow + Permission denied with DefaultNetworkPosture="audit"
	fd.UpdateNetworkSecurityPolicies("UPDATED", netAudit)
	fd.UpdateHostSecurityPolicies("UPDATED", hostAllowUDP)
	assertPosture("net then host (Allow, Denied)", tcpBlockedLog, "Block")

	fd.UpdateHostSecurityPolicies("DELETED", nil)
	fd.UpdateNetworkSecurityPolicies("DELETED", nil)
	fd.UpdateHostSecurityPolicies("UPDATED", hostAllowUDP)
	fd.UpdateNetworkSecurityPolicies("UPDATED", netAudit)
	assertPosture("host then net (Allow, Denied)", tcpBlockedLog, "Block")

	// Audit (Allow) + Passed with defaultPosture.NetworkAction="block"
	node.PolicyEnabled = tp.KubeArmorPolicyAudited
	fd.UpdateDefaultPosture("ADDED", "", tp.DefaultPosture{NetworkAction: "block"})

	fd.UpdateHostSecurityPolicies("DELETED", nil)
	fd.UpdateNetworkSecurityPolicies("DELETED", nil)
	fd.UpdateNetworkSecurityPolicies("UPDATED", netAudit)
	fd.UpdateHostSecurityPolicies("UPDATED", hostAllowUDP)
	assertPosture("net then host (Audit(Allow), Passed)", tcpPassedLog, "Audit (Block)")

	fd.UpdateHostSecurityPolicies("DELETED", nil)
	fd.UpdateNetworkSecurityPolicies("DELETED", nil)
	fd.UpdateHostSecurityPolicies("UPDATED", hostAllowUDP)
	fd.UpdateNetworkSecurityPolicies("UPDATED", netAudit)
	assertPosture("host then net (Audit(Allow), Passed)", tcpPassedLog, "Audit (Block)")
}
