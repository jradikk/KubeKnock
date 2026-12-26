package link

import (
	"path/filepath"
	"reflect"
	"testing"

	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
)

// The server sends nothing to an agent that names the current revision, so a restart
// must find everything that the revision stands for in the saved file.
func TestCacheIsComplete(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rules")
	var live, saved *Snapshot
	s := &Syncer{CacheFile: file, Apply: func(x *Snapshot) { live = x }}
	rule := func(id string) *apiv1.Rule {
		return &apiv1.Rule{Id: id, Name: id, Scope: &apiv1.Scope{Namespace: "a"}, Direction: apiv1.Direction_DIRECTION_EGRESS, Peer: &apiv1.Peer{Kind: &apiv1.Peer_Service{Service: &apiv1.ObjectRef{Namespace: "b", Name: "web"}}}, Action: apiv1.Action_ACTION_ALLOW}
	}
	pod := func(uid, ip string) *agentv1.Pod {
		return &agentv1.Pod{Uid: uid, Namespace: "a", Name: uid, Ips: []string{ip}, Workload: &apiv1.Workload{Kind: "Pod", Name: uid}}
	}
	u := &agentv1.Update{Revision: "1", Rules: []*apiv1.Rule{rule("r1")}, PodUids: []string{"self"}, Self: pod("self", "10.0.0.1")}
	u.Modes = []*apiv1.ModeSetting{{Namespace: "a", Mode: apiv1.Mode_MODE_RESTRICTIVE}}
	u.Exemptions = []*apiv1.ExemptionSetting{{Exemption: "cluster-dns", Enabled: false}}
	if err := s.update(u, true); err != nil {
		t.Fatal(err)
	}
	// A delta, which names only what changed among the rules.
	d := &agentv1.Update{Base: "1", Revision: "2", Rules: []*apiv1.Rule{rule("r2")}, RemovedRuleIds: []string{"r1"}, Modes: u.Modes, Exemptions: u.Exemptions, PodUids: u.PodUids, Self: u.Self,
		Peers: []*agentv1.Pod{pod("peer", "10.0.0.2")}, Services: []*agentv1.Service{{Namespace: "b", Name: "web", Ips: []string{"10.1.0.1"}}}}
	if err := s.update(d, true); err != nil {
		t.Fatal(err)
	}
	next := &Syncer{CacheFile: file, Apply: func(x *Snapshot) { saved = x }}
	if ok, err := next.LoadCache(); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if live.Self == nil || len(live.Peers) != 1 || len(live.Services) != 1 || len(live.Policy.Rules) != 1 || len(live.Policy.Modes) != 1 {
		t.Fatalf("incomplete before the restart: %+v", live)
	}
	if !reflect.DeepEqual(live, saved) {
		t.Errorf("after a restart:\n%+v\nwant\n%+v", saved, live)
	}
}
