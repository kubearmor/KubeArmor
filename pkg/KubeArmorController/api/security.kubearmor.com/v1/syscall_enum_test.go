// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package v1

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const (
	syscallEnumMarker = "// +kubebuilder:validation:Enum="
	feederSource      = "../../../../../KubeArmor/feeder/policyMatcher.go"
	monitorDir        = "../../../../../KubeArmor/monitor"
)

// syscallEnumFromMarker returns the values of the kubebuilder enum marker on the Syscall type.
func syscallEnumFromMarker(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("common.go")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(src), "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) != "type Syscall string" {
			continue
		}
		for j := i - 1; j >= 0 && strings.HasPrefix(strings.TrimSpace(lines[j]), "//"); j-- {
			marker := strings.TrimSpace(lines[j])
			if strings.HasPrefix(marker, syscallEnumMarker) {
				return strings.Split(strings.TrimPrefix(marker, syscallEnumMarker), ";")
			}
		}
	}
	t.Fatal("no kubebuilder enum marker found on type Syscall")
	return nil
}

// compositeStrings returns the string keys (or, with values=true, the string values) of the
// composite literal assigned to varName.
func compositeStrings(t *testing.T, path, varName string, values bool) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || spec.Names[0].Name != varName || len(spec.Values) != 1 {
			return true
		}
		lit, ok := spec.Values[0].(*ast.CompositeLit)
		if !ok {
			return true
		}
		found = true
		for _, elt := range lit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			side := kv.Key
			if values {
				side = kv.Value
			}
			if basic, ok := side.(*ast.BasicLit); ok && basic.Kind == token.STRING {
				key, err := strconv.Unquote(basic.Value)
				if err != nil {
					t.Fatal(err)
				}
				keys = append(keys, key)
			}
		}
		return false
	})
	if !found {
		t.Fatalf("%s not found in %s", varName, path)
	}
	return keys
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// TestSyscallEnumMatchesMonitoredSyscalls keeps the CRD enum on Syscall in sync with the
// syscalls the feeder treats as monitored.
func TestSyscallEnumMatchesMonitoredSyscalls(t *testing.T) {
	enum := sortedCopy(syscallEnumFromMarker(t))
	monitored := sortedCopy(compositeStrings(t, feederSource, "monitoredAuditedSyscalls", false))
	if !reflect.DeepEqual(enum, monitored) {
		t.Fatalf("Syscall enum %v does not match monitoredAuditedSyscalls %v", enum, monitored)
	}
}

// TestMonitoredSyscallsMatchMonitorAuditedSyscalls checks that the feeder list matches the
// syscalls the monitor audits, including the umount/umount2 naming, and that every allowed
// name is one the monitor can emit.
func TestMonitoredSyscallsMatchMonitorAuditedSyscalls(t *testing.T) {
	audited := compositeStrings(t, filepath.Join(monitorDir, "syscallParser.go"), "auditedSyscalls", true)
	want := make([]string, 0, len(audited))
	for _, name := range audited {
		// The monitor names the umount syscall SYS_UMOUNT2 in emitted events.
		if name == "umount" {
			name = "umount2"
		}
		want = append(want, name)
	}
	monitored := sortedCopy(compositeStrings(t, feederSource, "monitoredAuditedSyscalls", false))
	if !reflect.DeepEqual(sortedCopy(want), monitored) {
		t.Fatalf("monitoredAuditedSyscalls %v does not match monitor auditedSyscalls %v", monitored, sortedCopy(want))
	}

	emitted := map[string]struct{}{}
	namePattern := regexp.MustCompile("\"SYS_([A-Z0-9_]+)\"")
	for _, arch := range []string{"syscalls_amd64.go", "syscalls_arm64.go"} {
		src, err := os.ReadFile(filepath.Join(monitorDir, arch))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range namePattern.FindAllStringSubmatch(string(src), -1) {
			emitted[strings.ToLower(m[1])] = struct{}{}
		}
	}
	for _, name := range syscallEnumFromMarker(t) {
		if _, ok := emitted[name]; !ok {
			t.Errorf("syscall %q is allowed by the CRD enum but is never emitted by the monitor", name)
		}
	}
}

// TestGeneratedCRDsCarrySyscallEnum checks that every generated CRD copy limits the syscall
// items of matchSyscalls and matchPaths to the Syscall enum.
func TestGeneratedCRDsCarrySyscallEnum(t *testing.T) {
	want := sortedCopy(syscallEnumFromMarker(t))
	root := "../../../../../"
	files := []string{
		"pkg/KubeArmorController/config/crd/bases/security.kubearmor.com_kubearmorpolicies.yaml",
		"pkg/KubeArmorController/config/crd/bases/security.kubearmor.com_kubearmorhostpolicies.yaml",
		"pkg/KubeArmorController/config/crd/bases/security.kubearmor.com_kubearmorclusterpolicies.yaml",
		"pkg/KubeArmorController/crd/KubeArmorPolicy.yaml",
		"pkg/KubeArmorController/crd/KubeArmorHostPolicy.yaml",
		"pkg/KubeArmorController/crd/KubeArmorClusterPolicy.yaml",
		"deployments/CRD/KubeArmorPolicy.yaml",
		"deployments/CRD/KubeArmorHostPolicy.yaml",
		"deployments/CRD/KubeArmorClusterPolicy.yaml",
		"deployments/helm/KubeArmor/templates/crds/ksp.yaml",
		"deployments/helm/KubeArmor/templates/crds/hsp.yaml",
		"deployments/helm/KubeArmor/templates/crds/csp.yaml",
	}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		var crd map[string]interface{}
		if err := yaml.Unmarshal(data, &crd); err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		enums := syscallEnums(crd)
		if len(enums) != 2 {
			t.Errorf("%s: found %d syscall enums, want 2 (matchSyscalls and matchPaths)", f, len(enums))
		}
		for _, enum := range enums {
			if !reflect.DeepEqual(sortedCopy(enum), want) {
				t.Errorf("%s: syscall enum %v, want %v", f, enum, want)
			}
		}
	}
}

// syscallEnums walks a decoded CRD and collects the enum of every "syscall" array items schema.
func syscallEnums(node interface{}) [][]string {
	var out [][]string
	switch n := node.(type) {
	case map[string]interface{}:
		for key, val := range n {
			if key == "syscall" {
				if schema, ok := val.(map[string]interface{}); ok {
					if items, ok := schema["items"].(map[string]interface{}); ok {
						var enum []string
						if raw, ok := items["enum"].([]interface{}); ok {
							for _, v := range raw {
								if s, ok := v.(string); ok {
									enum = append(enum, s)
								}
							}
						}
						out = append(out, enum)
						continue
					}
				}
			}
			out = append(out, syscallEnums(val)...)
		}
	case []interface{}:
		for _, val := range n {
			out = append(out, syscallEnums(val)...)
		}
	}
	return out
}
