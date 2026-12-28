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

	"kubeknock/internal/access"
	"kubeknock/internal/convert"
	agentv1 "kubeknock/internal/gen/agent/v1"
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
	apiv1.UnimplementedAccessServiceServer
	apiv1.UnimplementedStatsServiceServer
	apiv1.UnimplementedAlertServiceServer
	Store *store.Store
	// Alerts sends tests. nil: this server has no key for secrets.
	Alerts *Alerts
	// MCPURL is empty if MCP is off.
	MCPURL string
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
	if p.App != "" && (source == "api" || source == "import") {
		source = "mcp"
	}
	return store.Actor{Name: p.Name, Source: source, Reason: comment, App: p.App}, nil
}

// need checks the role of the caller for a place.
func need(ctx context.Context, role access.Role, cluster, namespace string) error {
	if principalFrom(ctx).Can(role, cluster, namespace) {
		return nil
	}
	where := func(s, all string) string {
		if s == "" {
			return all
		}
		return fmt.Sprintf("%q", s)
	}
	return status.Errorf(codes.PermissionDenied, "this needs the role %s for cluster %s and namespace %s", role, where(cluster, "(all)"), where(namespace, "(all)"))
}

func needScope(ctx context.Context, role access.Role, s *apiv1.Scope) error {
	return need(ctx, role, s.GetCluster(), s.GetNamespace())
}

func sees(ctx context.Context, s *apiv1.Scope) bool {
	return principalFrom(ctx).Sees(s.GetCluster(), s.GetNamespace())
}

// changeable returns a rule for a change by the caller. The revision is checked
// here too: the scope that the permission is for must be the one that is changed.
func (a *API) changeable(ctx context.Context, id string, revision int64) error {
	r, err := a.Store.Rule(ctx, id)
	if err != nil {
		return fail(err)
	}
	if !sees(ctx, r.Scope) {
		return fail(store.ErrNotFound)
	}
	if err := needScope(ctx, access.Editor, r.Scope); err != nil {
		return err
	}
	if r.Revision != revision {
		return fail(store.ErrConflict)
	}
	return nil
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
	l = slices.DeleteFunc(l, func(r *apiv1.Rule) bool { return !sees(ctx, r.Scope) })
	return &apiv1.ListRulesResponse{Rules: l}, fail(err)
}

// GetRule implements RuleService.
func (a *API) GetRule(ctx context.Context, q *apiv1.GetRuleRequest) (*apiv1.Rule, error) {
	r, err := a.Store.Rule(ctx, q.Id)
	if err == nil && !sees(ctx, r.Scope) {
		r, err = nil, store.ErrNotFound
	}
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
	if err := needScope(ctx, access.Editor, q.Rule.Scope); err != nil {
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
	if err := a.changeable(ctx, q.Rule.Id, q.Rule.Revision); err != nil {
		return nil, err
	}
	if err := needScope(ctx, access.Editor, q.Rule.Scope); err != nil {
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
	if err := a.changeable(ctx, q.Id, q.Revision); err != nil {
		return nil, err
	}
	return &apiv1.DeleteRuleResponse{}, fail(a.Store.DeleteRule(ctx, by, q.Id, q.Revision))
}

// seesHistory needs the right to see every place that the rule has ever been in.
func seesHistory(ctx context.Context, h []store.Revision) bool {
	for _, v := range h {
		if v.Before != nil && !sees(ctx, v.Before.Scope) || v.After != nil && !sees(ctx, v.After.Scope) {
			return false
		}
	}
	return true
}

// ListRuleRevisions implements RuleService.
func (a *API) ListRuleRevisions(ctx context.Context, q *apiv1.ListRuleRevisionsRequest) (*apiv1.ListRuleRevisionsResponse, error) {
	h, err := a.Store.History(ctx, q.Id)
	if err != nil {
		return nil, fail(err)
	}
	out := &apiv1.ListRuleRevisionsResponse{}
	if !seesHistory(ctx, h) {
		return nil, fail(store.ErrNotFound)
	}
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
	if !seesHistory(ctx, h) {
		return nil, fail(store.ErrNotFound)
	}
	i := slices.IndexFunc(h, func(v store.Revision) bool { return v.Revision == q.ToRevision })
	if i < 0 || h[i].After == nil {
		return nil, invalid("revision %d has no content to restore", q.ToRevision)
	}
	if by.Reason == "" {
		by.Reason = fmt.Sprintf("rollback to revision %d", q.ToRevision)
	}
	r := h[i].After
	if err := needScope(ctx, access.Editor, r.Scope); err != nil {
		return nil, err
	}
	if h[0].After == nil { // deleted
		out, err := a.Store.CreateRule(ctx, by, r)
		return out, fail(err)
	}
	if err := a.changeable(ctx, q.Id, q.Revision); err != nil {
		return nil, err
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
		if err := needScope(ctx, access.Editor, r.Scope); err != nil {
			return nil, err
		}
		rs = append(rs, r)
	}
	var ms []*apiv1.ModeSetting
	for i := range p.Modes {
		if err := need(ctx, access.Admin, p.Modes[i].Cluster, p.Modes[i].Namespace); err != nil {
			return nil, err
		}
		ms = append(ms, convert.FromMode(&p.Modes[i]))
	}
	var es []*apiv1.ExemptionSetting
	for i := range p.Exemptions {
		if err := need(ctx, access.Admin, p.Exemptions[i].Cluster, p.Exemptions[i].Namespace); err != nil {
			return nil, err
		}
		es = append(es, convert.FromExemption(&p.Exemptions[i]))
	}
	if len(rs)+len(ms)+len(es) == 0 {
		return nil, invalid("the file has no rules and no settings")
	}
	res, err := a.Store.Import(ctx, by, rs, ms, es, q.DryRun)
	if err != nil {
		return nil, fail(err)
	}
	return &apiv1.ImportRulesResponse{Created: res.Created, Updated: res.Updated, Unchanged: uint32(res.Unchanged), Modes: uint32(len(ms)), Exemptions: uint32(len(es))}, nil
}

// ExportRules implements RuleService.
func (a *API) ExportRules(ctx context.Context, q *apiv1.ExportRulesRequest) (*apiv1.ExportRulesResponse, error) {
	p, err := a.policy(ctx, q.Cluster)
	if err != nil {
		return nil, fail(err)
	}
	who := principalFrom(ctx)
	p.Rules = slices.DeleteFunc(p.Rules, func(r rules.Rule) bool { return !who.Sees(r.Scope.Cluster, r.Scope.Namespace) })
	p.Modes = slices.DeleteFunc(p.Modes, func(m policy.ModeSetting) bool { return !who.Sees(m.Cluster, m.Namespace) })
	p.Exemptions = slices.DeleteFunc(p.Exemptions, func(e policy.ExemptionSetting) bool { return !who.Sees(e.Cluster, e.Namespace) })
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
	es, err := a.Store.Exemptions(ctx, cluster)
	if err != nil {
		return nil, err
	}
	for _, e := range es {
		c, err := convert.Exemption(e)
		if err != nil {
			return nil, err
		}
		p.Exemptions = append(p.Exemptions, c)
	}
	return p, nil
}

var builtin = []*apiv1.BuiltinExemption{
	{Name: policy.Loopback, Description: "Connections of a pod to itself"},
	{Name: policy.HealthProbe, Description: "Probes of the kubelet: from an address of the node to a declared probe port"},
	{Name: policy.ClusterDNS, Description: "DNS to the resolvers of the cluster"},
}

// ListExemptions implements RuleService.
func (a *API) ListExemptions(ctx context.Context, q *apiv1.ListExemptionsRequest) (*apiv1.ListExemptionsResponse, error) {
	l, err := a.Store.Exemptions(ctx, q.Cluster)
	l = slices.DeleteFunc(l, func(e *apiv1.ExemptionSetting) bool { return !principalFrom(ctx).Sees(e.Cluster, e.Namespace) })
	return &apiv1.ListExemptionsResponse{Builtin: builtin, Settings: l}, fail(err)
}

// SetExemption implements RuleService.
func (a *API) SetExemption(ctx context.Context, q *apiv1.SetExemptionRequest) (*apiv1.SetExemptionResponse, error) {
	by, err := actor(ctx, "api", q.Comment)
	if err != nil {
		return nil, err
	}
	if q.Setting == nil {
		return nil, invalid("the setting is missing")
	}
	if err := need(ctx, access.Admin, q.Setting.Cluster, q.Setting.Namespace); err != nil {
		return nil, err
	}
	if _, err := convert.Exemption(q.Setting); err != nil {
		return nil, invalid("%s", err)
	}
	return &apiv1.SetExemptionResponse{}, fail(a.Store.SetExemption(ctx, by, q.Setting, q.Remove))
}

// ListModes implements RuleService.
func (a *API) ListModes(ctx context.Context, q *apiv1.ListModesRequest) (*apiv1.ListModesResponse, error) {
	l, err := a.Store.Modes(ctx, q.Cluster)
	l = slices.DeleteFunc(l, func(m *apiv1.ModeSetting) bool { return !principalFrom(ctx).Sees(m.Cluster, m.Namespace) })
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
	if err := need(ctx, access.Admin, q.Mode.Cluster, q.Mode.Namespace); err != nil {
		return nil, err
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
		if !principalFrom(ctx).Sees(c.Name, "") {
			continue
		}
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
	if err := need(ctx, access.Admin, c.GetName(), ""); err != nil {
		return nil, err
	}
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
	if err := need(ctx, access.Admin, q.Name, ""); err != nil {
		return nil, err
	}
	return &apiv1.DeleteClusterResponse{}, fail(a.Store.DeleteCluster(ctx, by, q.Name))
}

// ListAgents implements ClusterService.
func (a *API) ListAgents(ctx context.Context, q *apiv1.ListAgentsRequest) (*apiv1.ListAgentsResponse, error) {
	if !principalFrom(ctx).Sees(q.Cluster, "") || q.Cluster == "" {
		return nil, need(ctx, access.Viewer, q.Cluster, "")
	}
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
	if err := need(ctx, access.Admin, q.Cluster, ""); err != nil {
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
	pods = slices.DeleteFunc(pods, func(p *agentv1.Pod) bool { return !principalFrom(ctx).Sees(q.Cluster, p.Namespace) })
	nodes, err := a.covered(ctx, q.Cluster)
	if err != nil {
		return nil, fail(err)
	}
	waiting, err := a.Store.PendingByWorkload(ctx, q.Cluster)
	if err != nil {
		return nil, fail(err)
	}
	key := func(x *agentv1.Pod) string {
		return x.Namespace + "/" + x.GetWorkload().GetKind() + "/" + x.GetWorkload().GetName()
	}
	managed := map[string]bool{}
	for _, x := range pods {
		managed[key(x)] = managed[key(x)] || !x.Unmanaged
	}
	found := map[string]*apiv1.WorkloadInfo{}
	out := &apiv1.ListWorkloadsResponse{}
	for _, x := range pods {
		k := key(x)
		if x.Unmanaged && managed[k] {
			continue // of a workload that is just being changed, only the pods that count
		}
		w := found[k]
		if w == nil {
			m := p.Mode(&rules.Subject{Cluster: q.Cluster, Namespace: x.Namespace, Workload: rules.Workload{Kind: x.GetWorkload().GetKind(), Name: x.GetWorkload().GetName()}}, rules.Permissive)
			w = &apiv1.WorkloadInfo{Namespace: x.Namespace, Workload: x.Workload, Mode: convert.FromMode(&policy.ModeSetting{Mode: m}).Mode, PendingRequests: waiting[k], Unmanaged: x.Unmanaged}
			found[k], out.Workloads = w, append(out.Workloads, w)
		}
		w.Pods++
		if x.Restrictive {
			w.Mode, w.ModeFromLabel = apiv1.Mode_MODE_RESTRICTIVE, true
		}
		if x.Unmanaged {
			continue
		}
		if w.Unenforceable == "" {
			w.Unenforceable = x.Unenforceable
		}
		switch {
		case x.HostNetwork:
			w.Unenforceable = "the pods use the network of the node"
		case x.Sidecar && nodes[sidecarOf(x)]:
			w.PodsCovered++
			w.AgentMode = "sidecar"
		case !x.Sidecar && nodes[x.Node]:
			w.PodsCovered++
			w.AgentMode = "daemonset"
		}
	}
	slices.SortFunc(out.Workloads, func(a, b *apiv1.WorkloadInfo) int {
		return strings.Compare(a.Namespace+"/"+a.Workload.GetKind()+"/"+a.Workload.GetName(), b.Namespace+"/"+b.Workload.GetKind()+"/"+b.Workload.GetName())
	})
	return out, nil
}

// ListAuditEntries implements AuditService.
func (a *API) ListAuditEntries(ctx context.Context, q *apiv1.ListAuditEntriesRequest) (*apiv1.ListAuditEntriesResponse, error) {
	if err := need(ctx, access.Admin, "", ""); err != nil {
		return nil, err
	}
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
