package config

import (
	"strings"
	"testing"
)

const head = "apiVersion: kubeknock.io/v1alpha1\nkind: AgentConfig\ncluster: {name: c1, resolvers: [10.43.0.10]}\n"

func TestParse(t *testing.T) {
	c, err := parse([]byte(head + "defaults: {mode: restrictive}\nlogging: {level: all, aggregationInterval: 5s}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mask != 0x30000000 || c.Defaults.Mode != "restrictive" || c.Defaults.FailurePolicy != "closed" || len(c.Cluster.Resolvers) != 1 || !c.CNI.Enabled {
		t.Errorf("%+v", c)
	}
	for _, bad := range []string{"defaults: {mode: strict}", "defaults: {onUnmatched: hold}", "typo: 1", "logging: {level: loud}", "logging: {aggregationInterval: 1ms}",
		"cni: {onAgentUnavailable: maybe}", "datapath: {conntrackMarkMask: x}", "defaults: {failurePolicy: ajar}", "agent: {mode: other}",
		"server: {address: 's:1'}", "server: {address: 's:1', caFile: a, tokenFile: b}\nagent: {rulesDir: /x}", "sync: {interval: 1h}", "defaults: {namespaceFailurePolicy: {a: maybe}}", "agent: {stateDir: /}", "agent: {stateDir: ''}", "agent: {stateDir: var/lib}", "agent: {stateDir: /var/lib/../..}"} {
		if _, err := parse([]byte(head + bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	if _, err := parse([]byte(strings.Replace(head, "name: c1, ", "", 1))); err == nil {
		t.Error("accepted a cluster without a name")
	}
}

func TestParseServer(t *testing.T) {
	const good = "apiVersion: kubeknock.io/v1alpha1\nkind: ServerConfig\ntrustDomain: t\ndatabase: {urlFile: a}\nca: {certFile: a, keyFile: b}\nagents: {names: [x]}\nbootstrapAdmin: {tokenFile: t}\n"
	if c, err := parseServer([]byte(good)); err != nil || c.Agents.Address != ":8443" {
		t.Fatal(c, err)
	}
	for _, bad := range []string{strings.Replace(good, "names: [x]", "names: []", 1), strings.Replace(good, "trustDomain: t\n", "", 1), good + "typo: 1\n", good + "api: {certFile: x}\n", strings.Replace(good, "ServerConfig", "AgentConfig", 1)} {
		if _, err := parseServer([]byte(bad)); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}
