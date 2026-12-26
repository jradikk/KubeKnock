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
		"cni: {onAgentUnavailable: maybe}", "datapath: {conntrackMarkMask: x}", "defaults: {failurePolicy: ajar}", "agent: {mode: other}"} {
		if _, err := parse([]byte(head + bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	if _, err := parse([]byte(strings.Replace(head, "name: c1, ", "", 1))); err == nil {
		t.Error("accepted a cluster without a name")
	}
}
