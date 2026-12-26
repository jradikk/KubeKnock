package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/identity"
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
	byNode map[string][]*agentv1.Pod
	gone   map[string]gonePod // by UID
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
	n := &clusterState{byNode: map[string][]*agentv1.Pod{}, gone: map[string]gonePod{}}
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
	alive := make(map[string]bool, len(pods))
	for _, p := range pods {
		n.byNode[p.Node] = append(n.byNode[p.Node], p)
		alive[p.Uid] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.clusters[cluster]; old != nil {
		now := time.Now()
		for uid, p := range old.gone {
			if !alive[uid] && now.Sub(p.at) < goneLimit {
				n.gone[uid] = p
			}
		}
		for _, l := range old.byNode {
			for _, p := range l {
				if _, known := n.gone[p.Uid]; !alive[p.Uid] && !known {
					n.gone[p.Uid] = gonePod{p, now}
				}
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
}

// viewFor selects the rules for one agent. The identity comes from its certificate,
// so an agent cannot ask for more than its own pods need.
func (c *clusterState) viewFor(id identity.ID) *view {
	var pods []*agentv1.Pod
	if id.Kind == identity.NodeAgent {
		pods = c.byNode[id.Node]
	}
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
	v.revision = hex.EncodeToString(h.Sum(nil)[:16])
	return v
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
	u := &agentv1.Update{Revision: v.revision, Modes: v.modes, Exemptions: v.exempt, PodUids: v.pods}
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
