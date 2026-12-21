// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package feeder

import (
	"sync"
	"testing"

	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func TestGlobToRegexp(t *testing.T) {
	tests := []struct {
		pattern string
		match   []string
		noMatch []string
	}{
		// not valid Go regexps: these were silently dropped (kubearmor/KubeArmor#3135)
		{"/**/*.conf", []string{"/etc/a.conf", "/etc/nginx/conf.d/x.conf"}, []string{"/etc/a.confx", "/etc/a_conf"}},
		{"/**/authorized_keys", []string{"/root/.ssh/authorized_keys", "/home/u/.ssh/authorized_keys"}, []string{"/root/.ssh/authorized_keys2"}},
		{"/tmp/*.sh", []string{"/tmp/x.sh", "/tmp/.sh"}, []string{"/tmp/a/x.sh", "/tmp/xsh"}},

		// patterns used in the repo's example policies
		{"/etc/*hado?", []string{"/etc/shadow", "/etc/gshadow"}, []string{"/etc/shadow-", "/etc/x/shadow"}},
		{"/home/user1/secret_data*", []string{"/home/user1/secret_data1.txt"}, []string{"/home/user1/secret_data/x"}},
		{"/*/*/*/kubectl", []string{"/usr/local/bin/kubectl"}, []string{"/usr/bin/kubectl", "/a/b/c/d/kubectl"}},

		// AppArmor syntax
		{"/etc/{passwd,shadow}", []string{"/etc/passwd", "/etc/shadow"}, []string{"/etc/group", "/etc/{passwd,shadow}"}},
		{"/etc/{pa{ss,th}wd,x}", []string{"/etc/passwd", "/etc/pathwd", "/etc/x"}, []string{"/etc/pawd"}},
		{"/dev/tty[0-9]", []string{"/dev/tty1"}, []string{"/dev/ttyS", "/dev/tty10"}},
		{"/dev/tty[^0-9]", []string{"/dev/ttyS"}, []string{"/dev/tty1"}},
		{"/x/[!0-9]", []string{"/x/!", "/x/5"}, []string{"/x/a"}}, // '!' does not negate in AppArmor
		{`/x/[a\-z]`, []string{"/x/a", "/x/-", "/x/z"}, []string{"/x/b"}},
		{`/x/[\]]`, []string{"/x/]"}, []string{"/x/a"}},

		// "*" and "**" as a whole path component match at least one character
		{"/tmp/*", []string{"/tmp/a"}, []string{"/tmp/", "/tmp/a/b"}},
		{"/tmp/**", []string{"/tmp/a", "/tmp/a/b"}, []string{"/tmp/"}},
		{"/*/bin", []string{"/usr/bin"}, []string{"//bin"}},
		{"/tmp/a*", []string{"/tmp/a", "/tmp/ab"}, []string{"/tmp/"}},

		// regexp metacharacters are literal
		{"/etc/a.b+c(d)|e$", []string{"/etc/a.b+c(d)|e$"}, []string{"/etc/aXb+c(d)|e$", "/etc/abbc"}},
		{`/tmp/\*`, []string{"/tmp/*"}, []string{"/tmp/x"}},
		{"/a,b", []string{"/a,b"}, []string{"/a"}},
	}

	for _, tc := range tests {
		re, err := globToRegexp(tc.pattern)
		if err != nil {
			t.Errorf("globToRegexp(%q) returned error: %v", tc.pattern, err)
			continue
		}
		for _, s := range tc.match {
			if !re.MatchString(s) {
				t.Errorf("pattern %q (regexp %q) should match %q", tc.pattern, re.String(), s)
			}
		}
		for _, s := range tc.noMatch {
			if re.MatchString(s) {
				t.Errorf("pattern %q (regexp %q) should not match %q", tc.pattern, re.String(), s)
			}
		}
	}
}

func TestGlobToRegexpInvalid(t *testing.T) {
	for _, pattern := range []string{"/etc/[abc", "/etc/{a,b", "/etc/a}", "/etc/[]", "/etc/[^]", "/etc/{a}", "/etc/a]"} {
		if _, err := globToRegexp(pattern); err == nil {
			t.Errorf("globToRegexp(%q) should fail", pattern)
		}
	}
}

// matchPatterns that are not valid Go regexps must still produce alerts
// (kubearmor/KubeArmor#3135)
func TestHostPolicyMatchPatternsAlert(t *testing.T) {
	cfg.GlobalCfg = cloneConfig()
	cfg.GlobalCfg.GRPC = "55557"
	cfg.GlobalCfg.LogPath = "none"

	// host policies are stored under the node name and looked up by cfg.GlobalCfg.Host
	node := tp.Node{NodeName: cfg.GlobalCfg.Host, PolicyEnabled: tp.KubeArmorPolicyEnabled}
	nodeLock := new(sync.RWMutex)

	fd := NewFeeder(&node, &nodeLock)
	if fd == nil {
		t.Fatalf("expected feeder to be created")
	}
	defer destroyFeederIfExists(fd, t)

	policy := tp.HostSecurityPolicy{Metadata: map[string]string{"policyName": "hsp-block-patterns"}}
	policy.Spec.File.MatchPatterns = []tp.FilePatternType{
		{Pattern: "/**/*.conf", Action: "Block"},
		{Pattern: "/**/authorized_keys", Action: "Block"},
	}
	fd.UpdateHostSecurityPolicies("ADDED", []tp.HostSecurityPolicy{policy})

	for _, resource := range []string{"/etc/nginx/nginx.conf", "/root/.ssh/authorized_keys"} {
		log := fd.UpdateMatchedPolicy(tp.Log{
			Operation:   "File",
			Resource:    resource,
			ProcessName: "/usr/bin/cat",
			Source:      "/usr/bin/cat",
			Result:      "Permission denied",
		})
		if log.PolicyName != "hsp-block-patterns" || log.Type != "MatchedHostPolicy" {
			t.Errorf("%s: got PolicyName=%q Type=%q, want hsp-block-patterns/MatchedHostPolicy", resource, log.PolicyName, log.Type)
		}
	}

	log := fd.UpdateMatchedPolicy(tp.Log{
		Operation:   "File",
		Resource:    "/etc/nginx/nginx.confx",
		ProcessName: "/usr/bin/cat",
		Source:      "/usr/bin/cat",
		Result:      "Permission denied",
	})
	if log.PolicyName == "hsp-block-patterns" {
		t.Errorf("/etc/nginx/nginx.confx should not match the policy")
	}
}
