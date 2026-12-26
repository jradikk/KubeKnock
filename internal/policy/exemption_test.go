package policy

import (
	"strings"
	"testing"

	"kubeknock/internal/product"
	"kubeknock/internal/rules"
)

func TestExemptions(t *testing.T) {
	web, db := &rules.Subject{Cluster: "c", Namespace: "shop", Workload: rules.Workload{Kind: "Deployment", Name: "web"}}, &rules.Subject{Cluster: "c", Namespace: "shop", Workload: rules.Workload{Kind: "StatefulSet", Name: "db"}}
	p := &Policy{}
	if !p.Exempt(Loopback, web) {
		t.Error("exemptions must be on without a setting")
	}
	p.Exemptions = []ExemptionSetting{{Exemption: ClusterDNS, Enabled: false}, {Exemption: ClusterDNS, Cluster: "c", Namespace: "shop", Workload: &web.Workload, Enabled: true}, {Exemption: HealthProbe, Cluster: "other"}}
	for _, x := range []struct {
		name string
		s    *rules.Subject
		want bool
	}{{ClusterDNS, web, true}, {ClusterDNS, db, false}, {HealthProbe, web, true}, {Loopback, db, true}} {
		if got := p.Exempt(x.name, x.s); got != x.want {
			t.Errorf("%s for %s: %t", x.name, x.s.Workload.Name, got)
		}
	}
	b, err := Format(p)
	if err != nil {
		t.Fatal(err)
	}
	q, err := Parse(strings.NewReader(string(b)))
	if err != nil || len(q.Exemptions) != 3 || q.Exempt(ClusterDNS, db) || !q.Exempt(ClusterDNS, web) {
		t.Errorf("%v %v\n%s", q, err, b)
	}
	for _, bad := range []string{"{exemption: cluster-dns}", "{exemption: server, enabled: false}", "{exemption: loopback, enabled: false, workload: {kind: Pod, name: x}}"} {
		if _, err := Parse(strings.NewReader("apiVersion: " + product.APIVersion + "\nkind: ExemptionSetting\nmetadata: {name: x}\nspec: " + bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
