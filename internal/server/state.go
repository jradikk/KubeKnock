package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"kubeknock/internal/convert"
	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/identity"
	"kubeknock/internal/inventory"
	"kubeknock/internal/rules"
	"kubeknock/internal/store"
)

const (
	goneLimit  = 10 * time.Minute
	pollEvery  = 10 * time.Second // in case a notification is lost
	retryAfter = 2 * time.Second
)

// clusterState is what the agents of one cluster can ask for. It is replaced as a
// whole.
type clusterState struct {
	rules  []*apiv1.Rule
	modes  []*apiv1.ModeSetting
	exempt []*apiv1.ExemptionSetting
	pods   map[string]*agentv1.Pod // by UID
	byNode map[string][]*agentv1.Pod
	gone   map[string]gonePod // by UID
	// services and inv serve sidecars, which cannot look up addresses themselves.
	services []*agentv1.Service
	inv      func() *inventory.Store
}

// owns reports whether the agent speaks for the pod. Every pod has one agent: the
// sidecar in it, or the agent of its node.
func owns(id identity.ID, p *agentv1.Pod) bool {
	if id.Kind == identity.Sidecar {
		return p.Uid == id.PodUID && p.Namespace == id.Namespace
	}
	return id.Kind == identity.NodeAgent && p.Node == id.Node && !p.Sidecar
}

// own returns the pods of an agent.
func (c *clusterState) own(id identity.ID) (out []*agentv1.Pod) {
	list := c.byNode[id.Node]
	if id.Kind == identity.Sidecar {
		if p := c.pods[id.PodUID]; p != nil {
			list = []*agentv1.Pod{p}
		}
	}
	for _, p := range list {
		if owns(id, p) {
			out = append(out, p)
		}
	}
	return out
}

// gonePod was deleted a short time ago. Its agent may still report what it did.
type gonePod struct {
	*agentv1.Pod
	at time.Time
}

// State caches the database for all agent streams of this replica.
type State struct {
	st  *store.Store
	acc *Access

	mu       sync.Mutex
	clusters map[string]*clusterState // only those that somebody asked for
	changed  chan struct{}            // closed and replaced on every change
}

// NewState returns an empty cache.
func NewState(st *store.Store, acc *Access) *State {
	return &State{st: st, acc: acc, clusters: map[string]*clusterState{}, changed: make(chan struct{})}
}

// Run follows the changes of all replicas until the context ends.
func (s *State) Run(ctx context.Context) {
	go func() {
		t := time.NewTicker(pollEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.refresh(ctx, store.Change{})
			}
		}
	}()
	for ctx.Err() == nil {
		err := s.st.Listen(ctx, func() { s.refresh(ctx, store.Change{}) }, func(c store.Change) { s.refresh(ctx, c) })
		if ctx.Err() != nil {
			return
		}
		slog.Error("the database connection for notifications was lost", "error", err)
		select {
		case <-ctx.Done():
		case <-time.After(retryAfter):
		}
	}
}

// refresh reloads what a change may have touched. An empty change means everything.
// On an error the old state stays, and the next poll tries again.
func (s *State) refresh(ctx context.Context, c store.Change) {
	if c.Topic == store.RequestsChanged {
		return // nothing that agents get
	}
	if c.Topic == "" || c.Topic == store.AccessChanged {
		if err := s.acc.Reload(ctx); err != nil {
			slog.Error("cannot read the registered clusters", "error", err)
		}
	}
	s.mu.Lock()
	var names []string
	for n := range s.clusters {
		if c.Cluster == "" || c.Cluster == n {
			names = append(names, n)
		}
	}
	s.mu.Unlock()
	for _, n := range names {
		if _, err := s.load(ctx, n); err != nil {
			slog.Error("cannot read the rules", "cluster", n, "error", err)
		}
	}
	s.mu.Lock()
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
}

func (s *State) load(ctx context.Context, cluster string) (*clusterState, error) {
	n := &clusterState{pods: map[string]*agentv1.Pod{}, byNode: map[string][]*agentv1.Pod{}, gone: map[string]gonePod{}}
	var err error
	if n.rules, err = s.st.Rules(ctx, cluster); err != nil {
		return nil, err
	}
	if n.modes, err = s.st.Modes(ctx, cluster); err != nil {
		return nil, err
	}
	if n.exempt, err = s.st.Exemptions(ctx, cluster); err != nil {
		return nil, err
	}
	pods, err := s.st.Pods(ctx, cluster, "")
	if err != nil {
		return nil, err
	}
	if n.services, err = s.st.Services(ctx, cluster); err != nil {
		return nil, err
	}
	for _, p := range pods {
		n.byNode[p.Node] = append(n.byNode[p.Node], p)
		n.pods[p.Uid] = p
	}
	n.inv = sync.OnceValue(func() *inventory.Store {
		inv := inventory.New()
		for _, p := range pods {
			inv.SetPod(convert.Pod(p))
		}
		for _, v := range n.services {
			inv.SetService(convert.Service(v))
		}
		return inv
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.clusters[cluster]; old != nil {
		now := time.Now()
		for uid, p := range old.gone {
			if n.pods[uid] == nil && now.Sub(p.at) < goneLimit {
				n.gone[uid] = p
			}
		}
		for uid, p := range old.pods {
			if _, known := n.gone[uid]; n.pods[uid] == nil && !known {
				n.gone[uid] = gonePod{p, now}
			}
		}
	}
	s.clusters[cluster] = n
	return n, nil
}

func (s *State) get(ctx context.Context, cluster string) (*clusterState, error) {
	s.mu.Lock()
	c := s.clusters[cluster]
	s.mu.Unlock()
	if c != nil {
		return c, nil
	}
	return s.load(ctx, cluster)
}

func (s *State) wait() <-chan struct{} { s.mu.Lock(); defer s.mu.Unlock(); return s.changed }

// view is everything that one agent should have.
type view struct {
	revision string
	rules    map[string]*apiv1.Rule
	modes    []*apiv1.ModeSetting
	pods     []string
	exempt   []*apiv1.ExemptionSetting
	// Only for sidecars.
	self     *agentv1.Pod
	peers    []*agentv1.Pod
	services []*agentv1.Service
}

// viewFor selects the rules for one agent. The identity comes from its certificate,
// so an agent cannot ask for more than its own pods need.
func (c *clusterState) viewFor(id identity.ID, resolvers []string) *view {
	pods := c.own(id)
	v := &view{rules: map[string]*apiv1.Rule{}, modes: c.modes, exempt: c.exempt}
	for _, p := range pods {
		v.pods = append(v.pods, p.Uid)
	}
	sort.Strings(v.pods)
	for _, r := range c.rules {
		if slices.ContainsFunc(pods, func(p *agentv1.Pod) bool { return applies(r.GetScope(), id.Cluster, p) }) {
			v.rules[r.Id] = r
		}
	}
	h := sha256.New()
	for _, k := range sortedKeys(v.rules) {
		fmt.Fprintf(h, "r %s %d\n", k, v.rules[k].Revision)
	}
	for _, m := range v.modes {
		fmt.Fprintf(h, "m %q %q %q %q %d\n", m.Cluster, m.Namespace, m.GetWorkload().GetKind(), m.GetWorkload().GetName(), m.Mode)
	}
	for _, e := range v.exempt {
		fmt.Fprintf(h, "e %q %q %q %q %q %t\n", e.Exemption, e.Cluster, e.Namespace, e.GetWorkload().GetKind(), e.GetWorkload().GetName(), e.Enabled)
	}
	fmt.Fprintf(h, "p %q\n", v.pods)
	if id.Kind == identity.Sidecar {
		if len(pods) == 1 {
			v.self = pods[0]
		}
		c.addPeers(v, resolvers)
		o := proto.MarshalOptions{Deterministic: true}
		b, err := o.Marshal(&agentv1.Update{Self: v.self, Peers: v.peers, Services: v.services})
		if err != nil {
			slog.Error("cannot compare the peers of a sidecar", "error", err) // it then gets them with the next change of its rules
		}
		h.Write(b)
	}
	v.revision = hex.EncodeToString(h.Sum(nil)[:16])
	return v
}

// addPeers adds the pods and Services that the rules of a sidecar name. It must not
// learn more about the cluster, because it runs inside an application's pod.
func (c *clusterState) addPeers(v *view, resolvers []string) {
	type workload struct{ namespace, kind, name string }
	namespaces, workloads, services := map[string]bool{}, map[workload]bool{}, map[string]bool{}
	for _, r := range v.rules {
		p := r.GetPeer()
		if n := p.GetNamespace(); n != "" {
			namespaces[n] = true
		}
		if w := p.GetWorkload(); w != nil {
			workloads[workload{w.Namespace, w.GetWorkload().GetKind(), w.GetWorkload().GetName()}] = true
		}
		if s := p.GetService(); s != nil {
			services[s.Namespace+"/"+s.Name] = true
		}
	}
	for _, p := range c.pods {
		if !p.HostNetwork && (namespaces[p.Namespace] || workloads[workload{p.Namespace, p.GetWorkload().GetKind(), p.GetWorkload().GetName()}]) {
			v.peers = append(v.peers, &agentv1.Pod{Uid: p.Uid, Namespace: p.Namespace, Name: p.Name, Workload: p.Workload, Ips: p.Ips})
		}
	}
	slices.SortFunc(v.peers, func(a, b *agentv1.Pod) int { return strings.Compare(a.Uid, b.Uid) })
	for _, s := range c.services { // sorted by the database
		if services[s.Namespace+"/"+s.Name] || slices.ContainsFunc(s.Ips, func(ip string) bool { return slices.Contains(resolvers, ip) }) {
			v.services = append(v.services, s)
		}
	}
}

// applies uses the evaluator's own matching, so server and agent cannot disagree.
func applies(s *apiv1.Scope, cluster string, p *agentv1.Pod) bool {
	sc := rules.Scope{Cluster: s.GetCluster(), Namespace: s.GetNamespace(), ServiceAccount: s.GetServiceAccount(), MatchLabels: s.GetMatchLabels()}
	if w := s.GetWorkload(); w != nil {
		sc.Workload = &rules.Workload{Kind: w.Kind, Name: w.Name}
	}
	return sc.Matches(&rules.Subject{Cluster: cluster, Namespace: p.Namespace, ServiceAccount: p.ServiceAccount, Labels: p.Labels,
		Workload: rules.Workload{Kind: p.GetWorkload().GetKind(), Name: p.GetWorkload().GetName()}})
}

func sortedKeys(m map[string]*apiv1.Rule) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// diff returns the update from old to v. old is nil for a snapshot.
func (v *view) diff(old *view) *agentv1.Update {
	u := &agentv1.Update{Revision: v.revision, Modes: v.modes, Exemptions: v.exempt, PodUids: v.pods, Self: v.self, Peers: v.peers, Services: v.services}
	if old != nil {
		u.Base = old.revision
		for _, k := range sortedKeys(old.rules) {
			if v.rules[k] == nil {
				u.RemovedRuleIds = append(u.RemovedRuleIds, k)
			}
		}
	}
	for _, k := range sortedKeys(v.rules) {
		if old == nil || old.rules[k] == nil || !proto.Equal(old.rules[k], v.rules[k]) {
			u.Rules = append(u.Rules, v.rules[k])
		}
	}
	return u
}
