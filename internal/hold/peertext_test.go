package hold

import (
	"net/netip"
	"testing"

	"kubeknock/internal/rules"
)

func TestPeerText(t *testing.T) {
	ref := &rules.ObjectRef{Namespace: "shop", Kind: "Deployment", Name: "web"}
	for want, x := range map[string]struct {
		peer rules.PeerSpec
		port uint32
	}{
		"shop/web:80":         {rules.PeerSpec{Service: ref}, 80},
		"shop/web":            {rules.PeerSpec{Workload: ref}, 0},
		"shop/*:53":           {rules.PeerSpec{Namespace: "shop"}, 53},
		"api.example.com:443": {rules.PeerSpec{Hostname: "api.example.com"}, 443},
		"192.0.2.1:25":        {rules.PeerSpec{CIDR: netip.MustParsePrefix("192.0.2.1/32")}, 25},
		"[2001:db8::1]:25":    {rules.PeerSpec{CIDR: netip.MustParsePrefix("2001:db8::1/128")}, 25},
		"192.0.2.0/24:25":     {rules.PeerSpec{CIDR: netip.MustParsePrefix("192.0.2.0/24")}, 25},
	} {
		if got := PeerText(PeerName(&x.peer), x.port); got != want {
			t.Errorf("%s: got %s, want %s", PeerName(&x.peer), got, want)
		}
	}
	if got := PeerText("", 0); got != "more destinations" {
		t.Errorf("no peer: got %s", got)
	}
}
