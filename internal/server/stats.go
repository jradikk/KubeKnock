package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"kubeknock/internal/access"
	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/identity"
	"kubeknock/internal/store"
)

const (
	day            = 24 * time.Hour
	maxConnections = 5000
	topTalkers     = 10
	silentAfter    = time.Minute
	maxAgentList   = 100
	// StatsRetention is how long connections are counted. It is also the longest
	// period that can be asked for.
	StatsRetention = 30 * day
)

// CleanStats deletes old statistics until the context ends.
func CleanStats(ctx context.Context, st *store.Store) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := st.DeleteConnections(ctx, time.Now().Add(-StatsRetention)); err != nil && ctx.Err() == nil {
			slog.Error("cannot delete old statistics", "error", err)
		}
		if err := st.CleanApps(ctx); err != nil && ctx.Err() == nil {
			slog.Error("cannot delete the logins of applications that have ended", "error", err)
		}
		if err := st.ForgetSidecars(ctx); err != nil && ctx.Err() == nil {
			slog.Error("cannot delete the status of old sidecars", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func since(d *durationpb.Duration, normal time.Duration) (time.Time, error) {
	if d != nil {
		if normal = d.AsDuration(); !d.IsValid() || normal <= 0 || normal > StatsRetention {
			return time.Time{}, invalid("the period must be at most 30 days")
		}
	}
	return time.Now().Add(-normal), nil
}

// ListConnections implements StatsService.
func (a *API) ListConnections(ctx context.Context, q *apiv1.ListConnectionsRequest) (*apiv1.ListConnectionsResponse, error) {
	from, err := since(q.Since, day)
	if err != nil {
		return nil, err
	}
	if q.Limit == 0 {
		q.Limit = 200
	}
	l, more, err := a.Store.Connections(ctx, store.ConnectionFilter{Grants: places(ctx), Cluster: q.Cluster, Namespace: q.Namespace, Workload: q.Workload, Direction: q.Direction, Verdict: q.Verdict, Since: from,
		Blocked: q.BlockedIfRestrictive, Limit: int(min(q.Limit, maxConnections))})
	return &apiv1.ListConnectionsResponse{Connections: l, More: more}, fail(err)
}

// GetOverview implements StatsService.
func (a *API) GetOverview(ctx context.Context, q *apiv1.GetOverviewRequest) (*apiv1.GetOverviewResponse, error) {
	from, err := since(q.Since, day)
	if err != nil {
		return nil, err
	}
	out, err := a.Store.Overview(ctx, places(ctx), q.Cluster, from, topTalkers)
	if err != nil {
		return nil, fail(err)
	}
	_, n, err := a.Store.Requests(ctx, places(ctx), q.Cluster, apiv1.RequestState_REQUEST_STATE_PENDING, 1)
	if err != nil {
		return nil, fail(err)
	}
	out.PendingRequests = uint32(n)
	cs, err := a.Store.Clusters(ctx)
	if err != nil {
		return nil, fail(err)
	}
	agents, err := a.Store.Agents(ctx, q.Cluster)
	if err != nil {
		return nil, fail(err)
	}
	for _, c := range cs {
		if q.Cluster != "" && q.Cluster != c.Name || !principalFrom(ctx).Can(access.Viewer, c.Name, "") {
			continue
		}
		h := &apiv1.ClusterHealth{Cluster: c.Name}
		for _, x := range agents {
			if x.Cluster != c.Name {
				continue
			}
			h.Agents++
			silent := time.Since(x.LastSeen) > silentAfter
			h.AgentList = append(h.AgentList, &apiv1.AgentHealth{Name: store.AgentName(x.Identity), LastSeen: timestamppb.New(x.LastSeen), Silent: silent})
			if silent {
				h.AgentsSilent++
				continue // its last numbers say nothing about now
			}
			h.PodsProtected += x.Status.PodsProtected
			h.PodsFailed += x.Status.PodsFailed
		}
		slices.SortStableFunc(h.AgentList, func(a, b *apiv1.AgentHealth) int {
			switch {
			case a.Silent == b.Silent:
				return 0
			case a.Silent:
				return -1
			}
			return 1
		})
		h.AgentList = h.AgentList[:min(len(h.AgentList), maxAgentList)]
		out.Clusters = append(out.Clusters, h)
	}
	return out, nil
}

// SuggestRules implements StatsService.
func (a *API) SuggestRules(ctx context.Context, q *apiv1.SuggestRulesRequest) (*apiv1.SuggestRulesResponse, error) {
	if q.Cluster == "" {
		return nil, invalid("suggestions need a cluster")
	}
	from, err := since(q.Since, 7*day)
	if err != nil {
		return nil, err
	}
	l, more, err := a.Store.Connections(ctx, store.ConnectionFilter{Grants: places(ctx), Cluster: q.Cluster, Namespace: q.Namespace, Since: from, Blocked: true, Limit: maxConnections})
	if err != nil {
		return nil, fail(err)
	}
	return &apiv1.SuggestRulesResponse{Suggestions: suggest(l), More: more}, nil
}

// suggest makes one rule for each workload, direction and peer. Only traffic that
// passed counts: what somebody denied, or what still waits, is not a suggestion.
func suggest(l []*apiv1.ConnectionStat) []*apiv1.SuggestedRule {
	found := map[string]*apiv1.SuggestedRule{}
	for _, c := range l {
		if c.Peer == nil || c.CurrentAction == apiv1.Action_ACTION_DENY || c.Verdict != apiv1.Verdict_VERDICT_OBSERVED && c.Verdict != apiv1.Verdict_VERDICT_ALLOWED {
			continue
		}
		b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(c.Peer)
		k := fmt.Sprintf("%s/%s/%s/%d/%s", c.Namespace, c.Workload.Kind, c.Workload.Name, c.Direction, b)
		s := found[k]
		if s == nil {
			s = &apiv1.SuggestedRule{LastSeen: c.LastSeen, Rule: &apiv1.Rule{Name: suggestedName(c, k), Action: apiv1.Action_ACTION_ALLOW, Direction: c.Direction, Peer: c.Peer,
				Scope: &apiv1.Scope{Cluster: c.Cluster, Namespace: c.Namespace, Workload: c.Workload}, Reason: "Suggested from traffic in permissive mode"}}
			found[k] = s
		}
		s.Connections += c.Count
		if c.LastSeen.AsTime().After(s.LastSeen.AsTime()) {
			s.LastSeen = c.LastSeen
		}
		if !slices.ContainsFunc(s.Rule.Ports, func(p *apiv1.Port) bool { return p.Protocol == c.Protocol && p.Port == c.Port }) {
			s.Rule.Ports = append(s.Rule.Ports, &apiv1.Port{Protocol: c.Protocol, Port: c.Port})
		}
	}
	out := make([]*apiv1.SuggestedRule, 0, len(found))
	for _, s := range found {
		slices.SortFunc(s.Rule.Ports, func(a, b *apiv1.Port) int {
			return cmp.Or(cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Port, b.Port))
		})
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *apiv1.SuggestedRule) int {
		return cmp.Or(strings.Compare(a.Rule.Scope.Namespace, b.Rule.Scope.Namespace), strings.Compare(a.Rule.Scope.Workload.Name, b.Rule.Scope.Workload.Name), strings.Compare(a.Rule.Name, b.Rule.Name))
	})
	return out
}

var notInName = regexp.MustCompile(`[^a-z0-9]+`)

// suggestedName is readable and always the same for the same rule.
func suggestedName(c *apiv1.ConnectionStat, key string) string {
	var peer string
	switch p := c.Peer.Kind.(type) {
	case *apiv1.Peer_Service:
		peer = p.Service.Name
	case *apiv1.Peer_Workload:
		peer = p.Workload.GetWorkload().GetName()
	case *apiv1.Peer_Hostname:
		peer = p.Hostname
	case *apiv1.Peer_Cidr:
		peer = strings.TrimSuffix(strings.TrimSuffix(p.Cidr, "/32"), "/128")
	}
	way := "to"
	if c.Direction == apiv1.Direction_DIRECTION_INGRESS {
		way = "from"
	}
	name := strings.Trim(notInName.ReplaceAllString(strings.ToLower(c.Workload.Name+"-"+way+"-"+peer), "-"), "-")
	h := sha256.Sum256([]byte(key))
	return name[:min(len(name), 200)] + "-" + hex.EncodeToString(h[:3])
}

// sidecarOf is the key of a pod with a sidecar in covered. No node has such a name.
func sidecarOf(p *agentv1.Pod) string { return "pod/" + p.Uid }

// covered returns the nodes of a cluster, and the pods with a sidecar, whose agent
// works.
func (a *API) covered(ctx context.Context, cluster string) (map[string]bool, error) {
	l, err := a.Store.Agents(ctx, cluster)
	out := map[string]bool{}
	for _, x := range l {
		id, err := identity.Parse(x.Identity)
		if err != nil || time.Since(x.LastSeen) > silentAfter {
			continue
		}
		switch id.Kind {
		case identity.NodeAgent:
			out[id.Node] = true
		case identity.Sidecar:
			out[sidecarOf(&agentv1.Pod{Uid: id.PodUID})] = true
		}
	}
	return out, err
}
