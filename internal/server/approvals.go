package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"kubeknock/internal/convert"
	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/rules"
	"kubeknock/internal/store"
)

const (
	maxAttempts   = 1000 // in one report
	defaultPeriod = time.Hour
	maxPeriod     = 10 * 365 * 24 * time.Hour
	maxRequests   = 1000
)

// storeAttempts saves what one agent reports. pods are those of its own node: an
// agent cannot open requests in the name of other pods.
func (a *Agents) storeAttempts(ctx context.Context, cluster string, pods []*agentv1.Pod, r *agentv1.AttemptReport) (*agentv1.AttemptAck, error) {
	if len(r.Attempts) > maxAttempts {
		return nil, status.Error(codes.InvalidArgument, "too many attempts in one report")
	}
	own := make(map[string]*agentv1.Pod, len(pods))
	for _, p := range pods {
		own[p.Uid] = p
	}
	ack := &agentv1.AttemptAck{Sequence: r.Sequence}
	unknown := map[string]bool{}
	var list []store.Attempt
	for _, x := range r.Attempts {
		p := own[x.PodUid]
		if p == nil {
			if !unknown[x.PodUid] {
				unknown[x.PodUid] = true
				ack.UnknownPodUids = append(ack.UnknownPodUids, x.PodUid)
			}
			continue
		}
		s := store.Attempt{Subject: rules.Subject{Cluster: cluster, Namespace: p.Namespace, ServiceAccount: p.ServiceAccount, Workload: rules.Workload{Kind: p.GetWorkload().GetKind(), Name: p.GetWorkload().GetName()}, Labels: p.Labels},
			Direction: x.Direction, Protocol: x.Protocol, Port: x.Port, Peer: x.Peer, Count: min(max(x.Count, 1), 1<<32), First: x.First.AsTime(), Last: x.Last.AsTime()}
		if x.Peer != nil {
			if _, err := convert.Conn(x.Direction, x.Protocol, x.Port, x.Peer); err != nil {
				slog.Warn("ignoring an attempt that cannot be read", "cluster", cluster, "pod", p.Namespace+"/"+p.Name, "error", err)
				continue
			}
		}
		list = append(list, s)
	}
	if len(list) == 0 {
		return ack, nil
	}
	if err := a.Store.AddAttempts(ctx, cluster, list); err != nil {
		slog.Error("cannot store approval requests", "cluster", cluster, "error", err)
		return nil, status.Error(codes.Unavailable, "the requests cannot be stored now")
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
	list, n, err := a.Store.Requests(ctx, q.Cluster, q.State, int(min(q.Limit, maxRequests)))
	if err != nil {
		return nil, fail(err)
	}
	return &apiv1.ListRequestsResponse{Requests: list, Pending: uint32(n)}, fail(a.markGone(ctx, list...))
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
	r, err := a.Store.Request(ctx, q.Id)
	if err != nil {
		return nil, fail(err)
	}
	return r, fail(a.markGone(ctx, r))
}

// DecideRequest implements ApprovalService.
func (a *API) DecideRequest(ctx context.Context, q *apiv1.DecideRequestRequest) (*apiv1.DecideRequestResponse, error) {
	by, err := actor(ctx, "approval", q.Comment)
	if err != nil {
		return nil, err
	}
	d := store.Decision{Action: q.Action, BothSides: q.BothSides}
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
	r, err := a.Store.Dismiss(ctx, by, q.Id)
	if err != nil {
		return nil, fail(err)
	}
	return r, fail(a.markGone(ctx, r))
}
