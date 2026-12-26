package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"kubeknock/internal/convert"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/identity"
	"kubeknock/internal/policy"
	"kubeknock/internal/rules"
	"kubeknock/internal/store"
)

const (
	maxComment = 1000
	maxImport  = 4 << 20
	maxAudit   = 500
)

// API implements the public services. Every call has a principal in its context,
// put there by the HTTP layer.
type API struct {
	apiv1.UnimplementedRuleServiceServer
	apiv1.UnimplementedClusterServiceServer
	apiv1.UnimplementedAuditServiceServer
	apiv1.UnimplementedApprovalServiceServer
	Store *store.Store
}

// fail turns an error into an answer. Unexpected ones are logged and not shown.
func fail(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, store.ErrConflict):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return status.FromContextError(err).Err()
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	slog.Error("request failed", "error", err)
	return status.Error(codes.Internal, "internal error; the log of the server has the reason")
}

func invalid(format string, a ...any) error {
	return status.Errorf(codes.InvalidArgument, format, a...)
}

func actor(ctx context.Context, source, comment string) (store.Actor, error) {
	p := principalFrom(ctx)
	if p == nil {
		return store.Actor{}, status.Error(codes.Unauthenticated, "not logged in")
	}
	if len(comment) > maxComment {
		return store.Actor{}, invalid("the comment is longer than %d bytes", maxComment)
	}
	return store.Actor{Name: p.Name, Source: source, Reason: comment}, nil
}

func checkRule(r *apiv1.Rule) error {
	if r == nil {
		return invalid("the rule is missing")
	}
	if r.Name == "" || len(r.Name) > 253 {
		return invalid("a rule needs a name of at most 253 bytes")
	}
	if _, err := convert.Rule(r); err != nil {
		return invalid("%s", err)
	}
	return nil
}

// ListRules implements RuleService.
func (a *API) ListRules(ctx context.Context, q *apiv1.ListRulesRequest) (*apiv1.ListRulesResponse, error) {
	l, err := a.Store.Rules(ctx, q.Cluster)
	return &apiv1.ListRulesResponse{Rules: l}, fail(err)
}

// GetRule implements RuleService.
func (a *API) GetRule(ctx context.Context, q *apiv1.GetRuleRequest) (*apiv1.Rule, error) {
	r, err := a.Store.Rule(ctx, q.Id)
	return r, fail(err)
}

// CreateRule implements RuleService.
func (a *API) CreateRule(ctx context.Context, q *apiv1.CreateRuleRequest) (*apiv1.Rule, error) {
	by, err := actor(ctx, "api", q.Comment)
	if err != nil {
		return nil, err
	}
	if err := checkRule(q.Rule); err != nil {
		return nil, err
	}
	r, err := a.Store.CreateRule(ctx, by, q.Rule)
	return r, fail(err)
}

// UpdateRule implements RuleService.
func (a *API) UpdateRule(ctx context.Context, q *apiv1.UpdateRuleRequest) (*apiv1.Rule, error) {
	by, err := actor(ctx, "api", q.Comment)
	if err != nil {
		return nil, err
	}
	if err := checkRule(q.Rule); err != nil {
		return nil, err
	}
	r, err := a.Store.UpdateRule(ctx, by, q.Rule)
	return r, fail(err)
}

// DeleteRule implements RuleService.
func (a *API) DeleteRule(ctx context.Context, q *apiv1.DeleteRuleRequest) (*apiv1.DeleteRuleResponse, error) {
	by, err := actor(ctx, "api", q.Comment)
	if err != nil {
		return nil, err
	}
	return &apiv1.DeleteRuleResponse{}, fail(a.Store.DeleteRule(ctx, by, q.Id, q.Revision))
}

// ListRuleRevisions implements RuleService.
func (a *API) ListRuleRevisions(ctx context.Context, q *apiv1.ListRuleRevisionsRequest) (*apiv1.ListRuleRevisionsResponse, error) {
	h, err := a.Store.History(ctx, q.Id)
	if err != nil {
		return nil, fail(err)
	}
	out := &apiv1.ListRuleRevisionsResponse{}
	for _, v := range h {
		out.Revisions = append(out.Revisions, &apiv1.RuleRevision{Revision: v.Revision, Author: v.Author, Comment: v.Reason, At: timestamppb.New(v.At), Before: v.Before, After: v.After})
	}
	return out, nil
}

// RollbackRule implements RuleService.
func (a *API) RollbackRule(ctx context.Context, q *apiv1.RollbackRuleRequest) (*apiv1.Rule, error) {
	by, err := actor(ctx, "api", q.Comment)
	if err != nil {
		return nil, err
	}
	h, err := a.Store.History(ctx, q.Id)
	if err != nil {
		return nil, fail(err)
	}
	i := slices.IndexFunc(h, func(v store.Revision) bool { return v.Revision == q.ToRevision })
	if i < 0 || h[i].After == nil {
		return nil, invalid("revision %d has no content to restore", q.ToRevision)
	}
	if by.Reason == "" {
		by.Reason = fmt.Sprintf("rollback to revision %d", q.ToRevision)
	}
	r := h[i].After
	if h[0].After == nil { // deleted
		out, err := a.Store.CreateRule(ctx, by, r)
		return out, fail(err)
	}
	r.Id, r.Revision = q.Id, q.Revision
	out, err := a.Store.UpdateRule(ctx, by, r)
	return out, fail(err)
}

// ImportRules implements RuleService.
func (a *API) ImportRules(ctx context.Context, q *apiv1.ImportRulesRequest) (*apiv1.ImportRulesResponse, error) {
	by, err := actor(ctx, "import", q.Comment)
	if err != nil {
		return nil, err
	}
	if len(q.Content) > maxImport {
		return nil, invalid("the file is larger than %d MiB", maxImport>>20)
	}
	p, err := policy.Parse(strings.NewReader(q.Content))
	if err != nil {
		return nil, invalid("%s", err)
	}
	var rs []*apiv1.Rule
	for i := range p.Rules {
		r := convert.FromRule(&p.Rules[i])
		if err := checkRule(r); err != nil {
			return nil, err
		}
		rs = append(rs, r)
	}
	var ms []*apiv1.ModeSetting
	for i := range p.Modes {
		ms = append(ms, convert.FromMode(&p.Modes[i]))
	}
	res, err := a.Store.Import(ctx, by, rs, ms, q.DryRun)
	if err != nil {
		return nil, fail(err)
	}
	return &apiv1.ImportRulesResponse{Created: res.Created, Updated: res.Updated, Unchanged: uint32(res.Unchanged), Modes: uint32(len(ms))}, nil
}

// ExportRules implements RuleService.
func (a *API) ExportRules(ctx context.Context, q *apiv1.ExportRulesRequest) (*apiv1.ExportRulesResponse, error) {
	p, err := a.policy(ctx, q.Cluster)
	if err != nil {
		return nil, fail(err)
	}
	b, err := policy.Format(p)
	return &apiv1.ExportRulesResponse{Content: string(b)}, fail(err)
}

func (a *API) policy(ctx context.Context, cluster string) (*policy.Policy, error) {
	rs, err := a.Store.Rules(ctx, cluster)
	if err != nil {
		return nil, err
	}
	ms, err := a.Store.Modes(ctx, cluster)
	if err != nil {
		return nil, err
	}
	p := &policy.Policy{}
	for _, r := range rs {
		c, err := convert.Rule(r)
		if err != nil {
			return nil, err
		}
		p.Rules = append(p.Rules, c)
	}
	for _, m := range ms {
		c, err := convert.Mode(m)
		if err != nil {
			return nil, err
		}
		p.Modes = append(p.Modes, c)
	}
	return p, nil
}

// ListModes implements RuleService.
func (a *API) ListModes(ctx context.Context, q *apiv1.ListModesRequest) (*apiv1.ListModesResponse, error) {
	l, err := a.Store.Modes(ctx, q.Cluster)
	return &apiv1.ListModesResponse{Modes: l}, fail(err)
}

// SetMode implements RuleService.
func (a *API) SetMode(ctx context.Context, q *apiv1.SetModeRequest) (*apiv1.SetModeResponse, error) {
	by, err := actor(ctx, "api", q.Comment)
	if err != nil {
		return nil, err
	}
	if q.Mode == nil {
		return nil, invalid("the mode is missing")
	}
	if q.Mode.Mode != apiv1.Mode_MODE_UNSPECIFIED {
		if _, err := convert.Mode(q.Mode); err != nil {
			return nil, invalid("%s", err)
		}
	}
	return &apiv1.SetModeResponse{}, fail(a.Store.SetMode(ctx, by, q.Mode))
}

// ListClusters implements ClusterService.
func (a *API) ListClusters(ctx context.Context, _ *apiv1.ListClustersRequest) (*apiv1.ListClustersResponse, error) {
	l, err := a.Store.Clusters(ctx)
	out := &apiv1.ListClustersResponse{}
	for _, c := range l {
		out.Clusters = append(out.Clusters, &apiv1.Cluster{Name: c.Name, Issuer: c.Issuer, Jwks: string(c.JWKS), AgentNamespace: c.AgentNamespace, AgentServiceAccount: c.AgentAccount, ControllerServiceAccount: c.ControllerAccount})
	}
	return out, fail(err)
}

// PutCluster implements ClusterService.
func (a *API) PutCluster(ctx context.Context, q *apiv1.PutClusterRequest) (*apiv1.Cluster, error) {
	by, err := actor(ctx, "api", q.Comment)
	if err != nil {
		return nil, err
	}
	c := q.Cluster
	if c.GetIssuer() == "" || c.GetAgentNamespace() == "" || c.GetAgentServiceAccount() == "" || c.GetControllerServiceAccount() == "" {
		return nil, invalid("issuer, agent_namespace, agent_service_account and controller_service_account are required")
	}
	if c.AgentServiceAccount == c.ControllerServiceAccount {
		return nil, invalid("agents and controller must use different ServiceAccounts")
	}
	if _, err := identity.ParseKeys([]byte(c.Jwks)); err != nil {
		return nil, invalid("%s", err)
	}
	if _, err := (identity.ID{TrustDomain: "x", Cluster: c.Name, Kind: identity.Controller}).URI(); err != nil {
		return nil, invalid("%q cannot be used as a cluster name: use letters, digits, '.', '_' and '-'", c.Name)
	}
	err = a.Store.PutCluster(ctx, by, &store.Cluster{Name: c.Name, Issuer: c.Issuer, JWKS: json.RawMessage(c.Jwks), AgentNamespace: c.AgentNamespace, AgentAccount: c.AgentServiceAccount, ControllerAccount: c.ControllerServiceAccount})
	return c, fail(err)
}

// DeleteCluster implements ClusterService.
func (a *API) DeleteCluster(ctx context.Context, q *apiv1.DeleteClusterRequest) (*apiv1.DeleteClusterResponse, error) {
	by, err := actor(ctx, "api", q.Comment)
	if err != nil {
		return nil, err
	}
	return &apiv1.DeleteClusterResponse{}, fail(a.Store.DeleteCluster(ctx, by, q.Name))
}

// ListAgents implements ClusterService.
func (a *API) ListAgents(ctx context.Context, q *apiv1.ListAgentsRequest) (*apiv1.ListAgentsResponse, error) {
	l, err := a.Store.Agents(ctx, q.Cluster)
	out := &apiv1.ListAgentsResponse{}
	for _, x := range l {
		out.Agents = append(out.Agents, &apiv1.Agent{Identity: x.Identity, Version: x.Status.Version, LastSeen: timestamppb.New(x.LastSeen), PodsProtected: x.Status.PodsProtected, PodsFailed: x.Status.PodsFailed, RulesRestored: x.Status.RulesRestored})
	}
	return out, fail(err)
}

// RevokeAgent implements ClusterService.
func (a *API) RevokeAgent(ctx context.Context, q *apiv1.RevokeAgentRequest) (*apiv1.RevokeAgentResponse, error) {
	by, err := actor(ctx, "api", q.Comment)
	if err != nil {
		return nil, err
	}
	id, err := identity.Parse(q.Identity)
	if err != nil || id.Cluster != q.Cluster {
		return nil, invalid("not an identity of cluster %q", q.Cluster)
	}
	return &apiv1.RevokeAgentResponse{}, fail(a.Store.Revoke(ctx, by, id))
}

// ListWorkloads implements ClusterService.
func (a *API) ListWorkloads(ctx context.Context, q *apiv1.ListWorkloadsRequest) (*apiv1.ListWorkloadsResponse, error) {
	pods, err := a.Store.Pods(ctx, q.Cluster, "")
	if err != nil {
		return nil, fail(err)
	}
	p, err := a.policy(ctx, q.Cluster)
	if err != nil {
		return nil, fail(err)
	}
	found := map[string]*apiv1.WorkloadInfo{}
	out := &apiv1.ListWorkloadsResponse{}
	for _, x := range pods {
		k := x.Namespace + "/" + x.GetWorkload().GetKind() + "/" + x.GetWorkload().GetName()
		w := found[k]
		if w == nil {
			m := p.Mode(&rules.Subject{Cluster: q.Cluster, Namespace: x.Namespace, Workload: rules.Workload{Kind: x.GetWorkload().GetKind(), Name: x.GetWorkload().GetName()}}, rules.Permissive)
			w = &apiv1.WorkloadInfo{Namespace: x.Namespace, Workload: x.Workload, Mode: convert.FromMode(&policy.ModeSetting{Mode: m}).Mode}
			if x.HostNetwork {
				w.Unenforceable = "the pods use the network of the node"
			}
			found[k], out.Workloads = w, append(out.Workloads, w)
		}
		w.Pods++
	}
	slices.SortFunc(out.Workloads, func(a, b *apiv1.WorkloadInfo) int {
		return strings.Compare(a.Namespace+"/"+a.Workload.GetKind()+"/"+a.Workload.GetName(), b.Namespace+"/"+b.Workload.GetKind()+"/"+b.Workload.GetName())
	})
	return out, nil
}

// ListAuditEntries implements AuditService.
func (a *API) ListAuditEntries(ctx context.Context, q *apiv1.ListAuditEntriesRequest) (*apiv1.ListAuditEntriesResponse, error) {
	n := int(q.Limit)
	if n == 0 {
		n = 100
	}
	if n > maxAudit || q.Before < 0 {
		return nil, invalid("limit must be at most %d, and before must not be negative", maxAudit)
	}
	l, err := a.Store.Audit(ctx, q.Before, n)
	if err != nil {
		return nil, fail(err)
	}
	out := &apiv1.ListAuditEntriesResponse{}
	for _, e := range l {
		d := &structpb.Struct{}
		if err := d.UnmarshalJSON(e.Detail); err != nil {
			return nil, fail(err)
		}
		out.Entries = append(out.Entries, &apiv1.AuditEntry{Id: e.ID, At: timestamppb.New(e.At), Actor: e.Actor, Action: e.Action, Target: e.Target, Detail: d})
	}
	return out, nil
}
