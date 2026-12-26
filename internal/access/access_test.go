package access

import "testing"

func TestCan(t *testing.T) {
	p := &Principal{Grants: []Grant{{Role: Viewer, Cluster: "c1"}, {Role: Editor, Cluster: "c1", Namespace: "shop"}, {Role: Approver, Namespace: "infra"}}}
	for _, c := range []struct {
		who       *Principal
		role      Role
		cluster   string
		namespace string
		can, sees bool
	}{
		{p, Viewer, "c1", "any", true, true},
		{p, Editor, "c1", "shop", true, true},
		{p, Admin, "c1", "shop", false, true},
		{p, Editor, "c1", "other", false, true},
		{p, Editor, "c1", "", false, true},   // a rule for all namespaces
		{p, Editor, "", "shop", false, true}, // a rule for all clusters
		{p, Editor, "c2", "shop", false, false},
		{p, Approver, "c2", "infra", true, true},
		{p, Viewer, "c2", "", false, true},
		{p, None, "c1", "shop", false, true},
		{&Principal{Grants: []Grant{{Role: Admin}}}, Admin, "", "", true, true},
		{&Principal{Grants: []Grant{{Role: None}}}, Viewer, "c1", "shop", false, false},
		{&Principal{}, Viewer, "c1", "shop", false, false},
		{nil, Viewer, "", "", false, false},
	} {
		if got := c.who.Can(c.role, c.cluster, c.namespace); got != c.can {
			t.Errorf("%+v: can %v", c, got)
		}
		if got := c.who.Sees(c.cluster, c.namespace); got != c.sees {
			t.Errorf("%+v: sees %v", c, got)
		}
	}
	for r := Viewer; r <= Admin; r++ {
		if got, err := ParseRole(r.String()); got != r || err != nil {
			t.Error(r, got, err)
		}
	}
	if _, err := ParseRole("none"); err == nil {
		t.Error("none can be granted")
	}
}
