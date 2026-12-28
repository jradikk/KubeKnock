package config

import (
	"fmt"
	"strings"
	"testing"
)

const head = "apiVersion: kubeknock.io/v1alpha1\nkind: AgentConfig\ncluster: {name: c1, resolvers: [10.43.0.10]}\n"

func TestParse(t *testing.T) {
	c, err := Parse([]byte(head + "defaults: {mode: restrictive}\nlogging: {level: all, aggregationInterval: 5s}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mask != 0x30000000 || c.Defaults.Mode != "restrictive" || c.Defaults.FailurePolicy != "closed" || len(c.Cluster.Resolvers) != 1 || !c.CNI.Enabled {
		t.Errorf("%+v", c)
	}
	for _, bad := range []string{"defaults: {mode: strict}", "defaults: {onUnmatched: hold}", "typo: 1", "logging: {level: loud}", "logging: {aggregationInterval: 1ms}",
		"cni: {onAgentUnavailable: maybe}", "datapath: {conntrackMarkMask: x}", "defaults: {failurePolicy: ajar}", "agent: {mode: other}",
		"server: {address: 's:1'}", "server: {address: 's:1', caFile: a, tokenFile: b}\nagent: {rulesDir: /x}", "sync: {interval: 1h}", "defaults: {namespaceFailurePolicy: {a: maybe}}", "agent: {stateDir: /}", "agent: {stateDir: ''}", "agent: {stateDir: var/lib}", "agent: {stateDir: /var/lib/../..}"} {
		if _, err := Parse([]byte(head + bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	if _, err := Parse([]byte(strings.Replace(head, "name: c1, ", "", 1))); err == nil {
		t.Error("accepted a cluster without a name")
	}
}

func TestParseServer(t *testing.T) {
	const good = "apiVersion: kubeknock.io/v1alpha1\nkind: ServerConfig\ntrustDomain: t\ndatabase: {urlFile: a}\nca: {certFile: a, keyFile: b}\nagents: {names: [x]}\nbootstrapAdmin: {tokenFile: t}\n"
	if c, err := parseServer([]byte(good)); err != nil || c.Agents.Address != ":8443" {
		t.Fatal(c, err)
	}
	if c, err := parseServer([]byte(good + "url: https://kk.example/\nmcp: {enabled: true}\n")); err != nil || c.URL != "https://kk.example" || !c.MCP.ClientDocuments || c.OIDC.URL != c.URL {
		t.Error(c, err)
	}
	if c, err := parseServer([]byte(good + "oidc: {url: https://old.example}\n")); err != nil || c.URL != "https://old.example" {
		t.Error(c, err)
	}
	const local = "localCluster: {name: main, agentNamespace: kk, agentServiceAccount: a, controllerServiceAccount: c}\n"
	if c, err := parseServer([]byte(good + local)); err != nil || c.LocalCluster.Name != "main" {
		t.Error(c, err)
	}
	for _, bad := range []string{good + "localCluster: {name: main}\n", good + strings.Replace(local, "main", "a/b", 1), good + strings.Replace(local, "Account: c", "Account: a", 1), strings.Replace(good, "names: [x]", "names: []", 1), strings.Replace(good, "trustDomain: t\n", "", 1), good + "typo: 1\n", good + "api: {certFile: x}\n", good + "url: http://kk.example\n", good + "url: https://kk.example/x\n", good + "mcp: {enabled: true}\n",
		good + "url: https://kk.example\nmcp: {enabled: true, loginLifetime: 1m}\n", good + "url: https://kk.example\nmcp: {enabled: true}\nui: {enabled: false}\n", strings.Replace(good, "ServerConfig", "AgentConfig", 1)} {
		if _, err := parseServer([]byte(bad)); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

func TestAgentModes(t *testing.T) {
	const server = "server: {address: \"s:1\", caFile: /ca, tokenFile: /t}\n"
	base := head
	c, err := Parse([]byte(base + server + "agent: {mode: daemonset, namespaceModes: {a: sidecar}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Agent.ModeOf("a") != Sidecar || c.Agent.ModeOf("b") != DaemonSet {
		t.Error(c.Agent)
	}
	for _, bad := range []string{server + "agent: {mode: other}\n", server + "agent: {namespaceModes: {a: other}}\n", "agent: {rulesDir: /r, namespaceModes: {a: sidecar}}\n"} {
		if _, err := Parse([]byte(base + bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestOTLP(t *testing.T) {
	const base = head + "logging: {otlp: {enabled: true, endpoint: %q, ca: %q}}\n"
	for _, tc := range []struct {
		endpoint, ca string
		ok           bool
	}{
		{"http://collector.o11y.svc:4318", "", true}, {"https://collector:4318/", "x", true}, {"https://collector:4318", "", false},
		{"", "", false}, {"collector:4317", "", false}, {"grpc://collector:4317", "", false}, {"http://collector:4318/v1/logs", "", false}, {"http://user:pw@collector:4318", "", false},
	} {
		if _, err := Parse(fmt.Appendf(nil, base, tc.endpoint, tc.ca)); (err == nil) != tc.ok {
			t.Errorf("%q with root %q: %v", tc.endpoint, tc.ca, err)
		}
	}
}
