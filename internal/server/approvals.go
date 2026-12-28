package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"kubeknock/internal/access"
	"kubeknock/internal/convert"
	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/hold"
	"kubeknock/internal/identity"
	"kubeknock/internal/inventory"
	"kubeknock/internal/rules"
	"kubeknock/internal/store"
)

const (
	maxAttempts   = 1000 // in one report
	defaultPeriod = time.Hour
	maxPeriod     = 10 * 365 * 24 * time.Hour
	maxRequests   = 1000
)

// attempts reads what one agent reports. It accepts only the agent's own pods: an
// agent cannot speak in the name of others.
func attempts(cluster string, cs *clusterState, id identity.ID, r *agentv1.AttemptReport, add func(*agentv1.Attempt, store.Attempt)) (*agentv1.AttemptAck, error) {
	if len(r.Attempts) > maxAttempts {
		return nil, status.Error(codes.InvalidArgument, "too many attempts in one report")
	}
	ack := &agentv1.AttemptAck{Sequence: r.Sequence}
	unknown := map[string]bool{}
	for _, x := range r.Attempts {
		p := cs.pods[x.PodUid]
		if p == nil {
			p = cs.gone[x.PodUid].Pod
		}
		if p == nil || !owns(id, p) {
			if !unknown[x.PodUid] {
				unknown[x.PodUid] = true
				ack.UnknownPodUids = append(ack.UnknownPodUids, x.PodUid)
			}
			continue
		}
		if x.Peer != nil {
			if id.Kind == identity.Sidecar {
				x.Peer = cs.resolve(x)
			}
			if _, err := convert.Conn(x.Direction, x.Protocol, x.Port, x.Peer); err != nil {
				slog.Warn("ignoring an attempt that cannot be read", "cluster", cluster, "pod", p.Namespace+"/"+p.Name, "error", err)
				continue
			}
		}
		add(x, store.Attempt{Subject: rules.Subject{Cluster: cluster, Namespace: p.Namespace, ServiceAccount: p.ServiceAccount, Workload: rules.Workload{Kind: p.GetWorkload().GetKind(), Name: p.GetWorkload().GetName()}, Labels: p.Labels},
			Direction: x.Direction, Protocol: x.Protocol, Port: x.Port, Peer: x.Peer, Process: x.Process[:min(len(x.Process), 4096)], Count: min(max(x.Count, 1), 1<<32), First: x.First.AsTime(), Last: x.Last.AsTime()})
	}
	return ack, nil
}

// resolve finds out who is behind an address that a sidecar has seen. It knows only
// the peers of its rules, and it must not decide what others are called.
func (c *clusterState) resolve(x *agentv1.Attempt) *apiv1.PeerInfo {
	raw := &apiv1.PeerInfo{Address: x.Peer.Address, Hostnames: x.Peer.Hostnames}
	conn, err := convert.Conn(x.Direction, x.Protocol, x.Port, raw)
	if err != nil {
		return raw // the caller refuses it
	}
	port := inventory.Port{}
	if conn.Direction == rules.Egress {
		port = inventory.Port{Protocol: conn.Protocol, Port: conn.Port}
	}
	p, _ := c.inv().Peer(conn.Peer.Addr, port)
	p.Hostnames = raw.Hostnames
	a := &hold.Attempt{Seen: p}
	if len(p.Services) > 0 && p.Namespace == "" {
		ws, n := c.inv().Backends(p.Services[0], conn.Protocol)
		for _, w := range ws {
			a.Backends = append(a.Backends, hold.Backend{ObjectRef: w, Port: n})
		}
	}
	return convert.PeerInfo(a)
}

func (a *Agents) storeAttempts(ctx context.Context, cluster string, cs *clusterState, id identity.ID, r *agentv1.AttemptReport) (*agentv1.AttemptAck, error) {
	var list []store.Attempt
	ack, err := attempts(cluster, cs, id, r, func(_ *agentv1.Attempt, s store.Attempt) { list = append(list, s) })
	if err != nil || len(list) == 0 {
		return ack, err
	}
	if err := a.Store.AddAttempts(ctx, cluster, list); err != nil {
		slog.Error("cannot store approval requests", "cluster", cluster, "error", err)
		return nil, status.Error(codes.Unavailable, "the requests cannot be stored now")
	}
	return ack, nil
}

func (a *Agents) storeConnections(ctx context.Context, cluster string, cs *clusterState, id identity.ID, r *agentv1.AttemptReport) (*agentv1.AttemptAck, error) {
	var list []store.Connections
	ack, err := attempts(cluster, cs, id, r, func(x *agentv1.Attempt, s store.Attempt) {
		if x.Verdict >= apiv1.Verdict_VERDICT_ALLOWED && x.Verdict <= apiv1.Verdict_VERDICT_OBSERVED {
			list = append(list, store.Connections{Attempt: s, Verdict: x.Verdict, Rule: x.RuleId})
		}
	})
	if err != nil || len(list) == 0 {
		return ack, err
	}
	if err := a.Store.AddConnections(ctx, cluster, list); err != nil {
		slog.Error("cannot store statistics", "cluster", cluster, "error", err)
		return nil, status.Error(codes.Unavailable, "the statistics cannot be stored now")
	}
	return ack, nil
}

// ListRequests implements ApprovalService.
func (a *API) ListRequests(ctx context.Context, q *apiv1.ListRequestsRequest) (*apiv1.ListRequestsResponse, error) {
	if q.State == apiv1.RequestState_REQUEST_STATE_UNSPECIFIED {
		q.State = apiv1.RequestState_REQUEST_STATE_PENDING
	}
	if q.Limit == 0 {
		q.Limit = 200
	}
	list, n, err := a.Store.Requests(ctx, places(ctx), q.Cluster, q.State, int(min(q.Limit, maxRequests)))
	if err != nil {
		return nil, fail(err)
	}
	return &apiv1.ListRequestsResponse{Requests: list, Pending: uint32(n)}, fail(a.markGone(ctx, list...))
}

// places returns the grants of the caller. It is never nil, which would mean all.
func places(ctx context.Context) []access.Grant {
	return append([]access.Grant{}, principalFrom(ctx).Grants...)
}

// request returns a request if the caller has the role for its workload.
func (a *API) request(ctx context.Context, id string, role access.Role) (*apiv1.ApprovalRequest, error) {
	r, err := a.Store.Request(ctx, id)
	if err != nil {
		return nil, fail(err)
	}
	if !principalFrom(ctx).Can(access.Viewer, r.Cluster, r.Namespace) {
		return nil, fail(store.ErrNotFound)
	}
	return r, need(ctx, role, r.Cluster, r.Namespace)
}

// markGone sets workload_gone for requests whose workload has no pods.
func (a *API) markGone(ctx context.Context, list ...*apiv1.ApprovalRequest) error {
	type workload struct{ cluster, namespace, kind, name string }
	alive, loaded := map[workload]bool{}, map[string]bool{}
	for _, r := range list {
		if !loaded[r.Cluster] {
			loaded[r.Cluster] = true
			pods, err := a.Store.Pods(ctx, r.Cluster, "")
			if err != nil {
				return err
			}
			for _, p := range pods {
				alive[workload{r.Cluster, p.Namespace, p.GetWorkload().GetKind(), p.GetWorkload().GetName()}] = true
			}
		}
		r.WorkloadGone = !alive[workload{r.Cluster, r.Namespace, r.GetWorkload().GetKind(), r.GetWorkload().GetName()}]
	}
	return nil
}

// GetRequest implements ApprovalService.
func (a *API) GetRequest(ctx context.Context, q *apiv1.GetRequestRequest) (*apiv1.ApprovalRequest, error) {
	r, err := a.request(ctx, q.Id, access.Viewer)
	if err != nil {
		return nil, err
	}
	return r, fail(a.markGone(ctx, r))
}

// DecideRequest implements ApprovalService.
func (a *API) DecideRequest(ctx context.Context, q *apiv1.DecideRequestRequest) (*apiv1.DecideRequestResponse, error) {
	by, err := actor(ctx, "approval", q.Comment)
	if err != nil {
		return nil, err
	}
	if _, err := a.request(ctx, q.Id, access.Approver); err != nil {
		return nil, err
	}
	// The rule for the other side may belong to a namespace of somebody else.
	d := store.Decision{Action: q.Action, BothSides: q.BothSides, May: func(s *apiv1.Scope) error { return needScope(ctx, access.Approver, s) }}
	if q.Action != apiv1.Action_ACTION_ALLOW && q.Action != apiv1.Action_ACTION_DENY {
		return nil, invalid("the action must be allow or deny")
	}
	if q.Always && q.Period != nil {
		return nil, invalid("always and period exclude each other")
	}
	if !q.Always {
		p := defaultPeriod
		if q.Period != nil {
			if p = q.Period.AsDuration(); !q.Period.IsValid() || p < time.Second || p > maxPeriod {
				return nil, invalid("the period must be between one second and ten years")
			}
		}
		d.ExpiresAt = time.Now().Add(p)
	}
	r, made, err := a.Store.Decide(ctx, by, q.Id, d)
	switch {
	case errors.Is(err, store.ErrGrouped), errors.Is(err, store.ErrOtherSide):
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	case err != nil:
		return nil, fail(err)
	}
	return &apiv1.DecideRequestResponse{Request: r, Rules: made}, fail(a.markGone(ctx, r))
}

// DismissRequest implements ApprovalService.
func (a *API) DismissRequest(ctx context.Context, q *apiv1.DismissRequestRequest) (*apiv1.ApprovalRequest, error) {
	by, err := actor(ctx, "approval", q.Comment)
	if err != nil {
		return nil, err
	}
	if _, err := a.request(ctx, q.Id, access.Approver); err != nil {
		return nil, err
	}
	r, err := a.Store.Dismiss(ctx, by, q.Id)
	if err != nil {
		return nil, fail(err)
	}
	return r, fail(a.markGone(ctx, r))
}

func fromGrant(kind, subject string, g access.Grant) *apiv1.Grant {
	out := &apiv1.Grant{Cluster: g.Cluster, Namespace: g.Namespace, Role: apiv1.Role(g.Role)}
	switch kind {
	case "user":
		out.User = subject
	case "group":
		out.Group = subject
	}
	return out
}

// WhoAmI implements AccessService.
func (a *API) WhoAmI(ctx context.Context, _ *apiv1.WhoAmIRequest) (*apiv1.WhoAmIResponse, error) {
	p := principalFrom(ctx)
	out := &apiv1.WhoAmIResponse{Name: p.Name}
	for _, g := range p.Grants {
		out.Grants = append(out.Grants, fromGrant("", "", g))
	}
	return out, nil
}

// ListGrants implements AccessService.
func (a *API) ListGrants(ctx context.Context, _ *apiv1.ListGrantsRequest) (*apiv1.ListGrantsResponse, error) {
	l, err := a.Store.Grants(ctx)
	if err != nil {
		return nil, fail(err)
	}
	out := &apiv1.ListGrantsResponse{}
	for _, g := range l {
		if principalFrom(ctx).Can(access.Admin, g.Cluster, g.Namespace) {
			out.Grants = append(out.Grants, fromGrant(g.Kind, g.Subject, g.Grant))
		}
	}
	return out, nil
}

// PutGrant implements AccessService.
func (a *API) PutGrant(ctx context.Context, q *apiv1.PutGrantRequest) (*apiv1.PutGrantResponse, error) {
	by, err := actor(ctx, "api", q.Comment)
	if err != nil {
		return nil, err
	}
	g := q.Grant
	if err := need(ctx, access.Admin, g.GetCluster(), g.GetNamespace()); err != nil {
		return nil, err
	}
	if (g.GetUser() == "") == (g.GetGroup() == "") {
		return nil, invalid("a grant needs either a user or a group")
	}
	if g.GetUser() == BootstrapName {
		return nil, invalid("the bootstrap admin cannot be changed here")
	}
	if q.Remove {
		g.Role = apiv1.Role_ROLE_UNSPECIFIED
	} else if g.Role < apiv1.Role_ROLE_VIEWER || g.Role > apiv1.Role_ROLE_ADMIN {
		return nil, invalid("unknown role")
	}
	n := &store.Grant{Kind: "user", Subject: g.User, Grant: access.Grant{Role: access.Role(g.Role), Cluster: g.Cluster, Namespace: g.Namespace}}
	if g.Group != "" {
		n.Kind, n.Subject = "group", g.Group
	}
	return &apiv1.PutGrantResponse{}, fail(a.Store.PutGrant(ctx, by, n))
}

// everybody returns "" for an administrator of everything, and the name of anybody else.
func everybody(p *access.Principal) string {
	if p.Can(access.Admin, "", "") {
		return ""
	}
	return p.Name
}

// ListApps implements AccessService.
func (a *API) ListApps(ctx context.Context, _ *apiv1.ListAppsRequest) (*apiv1.ListAppsResponse, error) {
	l, err := a.Store.Apps(ctx, everybody(principalFrom(ctx)))
	out := &apiv1.ListAppsResponse{McpUrl: a.MCPURL}
	for _, x := range l {
		out.Apps = append(out.Apps, &apiv1.App{Id: x.ID, Name: x.Name, User: x.User, Scopes: x.Scopes, CreatedAt: timestamppb.New(x.CreatedAt), LastUsed: timestamppb.New(x.LastUsed), ExpiresAt: timestamppb.New(x.Expires)})
	}
	return out, fail(err)
}

// DisconnectApp implements AccessService.
func (a *API) DisconnectApp(ctx context.Context, q *apiv1.DisconnectAppRequest) (*apiv1.DisconnectAppResponse, error) {
	by, err := actor(ctx, "api", "")
	if err != nil {
		return nil, err
	}
	return &apiv1.DisconnectAppResponse{}, fail(a.Store.DeleteApp(ctx, by, q.Id, everybody(principalFrom(ctx))))
}
