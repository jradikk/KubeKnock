package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "kubeknock/internal/gen/agent/v1"
	"kubeknock/internal/identity"
	"kubeknock/internal/store"
)

const (
	// idleLimit ends streams of agents that are gone without a goodbye.
	idleLimit    = 2 * time.Minute
	maxInventory = 200_000 // objects in one snapshot
	maxResolvers = 16
)

// Agents serves rules to agents.
type Agents struct {
	agentv1.UnimplementedAgentServiceServer
	Access *Access
	State  *State
	Store  *store.Store
	Now    func() time.Time
}

// Sync implements the service.
func (a *Agents) Sync(stream agentv1.AgentService_SyncServer) error {
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	c, err := a.Access.authenticate(ctx, a.Now(), identity.NodeAgent, identity.Sidecar)
	if err != nil {
		return err
	}
	polls, errc := make(chan *agentv1.SyncRequest), make(chan error, 1)
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				errc <- err
				return
			}
			select {
			case polls <- m:
			case <-ctx.Done():
				return
			}
		}
	}()
	idle := time.NewTimer(idleLimit)
	defer idle.Stop()
	var sent *view // what the agent has, as far as this stream knows
	var resolvers []string
	for {
		changed := a.State.wait() // before reading the state, so no change is missed
		var poll *agentv1.Poll
		var attempts, connections *agentv1.AttemptReport
		if sent == nil { // nothing may be sent before the first poll
			changed = nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errc:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case <-idle.C:
			return status.Error(codes.DeadlineExceeded, "no poll for too long")
		case <-changed:
		case m := <-polls:
			idle.Reset(idleLimit)
			if poll, attempts, connections = m.GetPoll(), m.GetAttempts(), m.GetConnections(); poll == nil && attempts == nil && connections == nil {
				continue // from a newer agent
			}
		}
		if err := a.Access.check(c, a.Now()); err != nil {
			return status.Error(codes.Unauthenticated, err.Error())
		}
		cs, err := a.State.get(ctx, c.id.Cluster)
		if err != nil {
			slog.Error("cannot read the rules", "cluster", c.id.Cluster, "error", err)
			return status.Error(codes.Unavailable, "the rules cannot be read now")
		}
		if attempts != nil {
			ack, err := a.storeAttempts(ctx, c.id.Cluster, cs, c.id, attempts)
			if err != nil {
				return err
			}
			if err := stream.Send(&agentv1.SyncResponse{Message: &agentv1.SyncResponse_AttemptsStored{AttemptsStored: ack}}); err != nil {
				return err
			}
		}
		if connections != nil {
			ack, err := a.storeConnections(ctx, c.id.Cluster, cs, c.id, connections)
			if err != nil {
				return err
			}
			if err := stream.Send(&agentv1.SyncResponse{Message: &agentv1.SyncResponse_ConnectionsStored{ConnectionsStored: ack}}); err != nil {
				return err
			}
		}
		if poll == nil {
			// This also catches up if the rules changed meanwhile.
			if sent == nil {
				continue
			}
		}
		if poll != nil {
			if resolvers = poll.Resolvers; len(resolvers) > maxResolvers {
				return status.Error(codes.InvalidArgument, "too many resolvers")
			}
		}
		v := cs.viewFor(c.id, resolvers)
		if poll == nil {
			if v.revision == sent.revision {
				continue
			}
			if err := send(stream, v.diff(sent)); err != nil {
				return err
			}
			sent = v
			continue
		}
		if err := a.Store.SawAgent(ctx, c.id, poll.Revision, poll.GetStatus()); err != nil {
			slog.Warn("cannot store the status of an agent", "agent", c.id.String(), "error", err)
		}
		switch {
		case poll.Revision == v.revision:
			err = stream.Send(&agentv1.SyncResponse{Message: &agentv1.SyncResponse_NotModified{NotModified: &agentv1.NotModified{}}})
		case sent != nil && poll.Revision == sent.revision:
			err = send(stream, v.diff(sent))
		default:
			err = send(stream, v.diff(nil))
		}
		if err != nil {
			return err
		}
		sent = v
	}
}

func send(s agentv1.AgentService_SyncServer, u *agentv1.Update) error {
	return s.Send(&agentv1.SyncResponse{Message: &agentv1.SyncResponse_Update{Update: u}})
}

// Inventory receives pods and Services from controllers.
type Inventory struct {
	agentv1.UnimplementedInventoryServiceServer
	Access *Access
	Store  *store.Store
	Now    func() time.Time
}

// Report implements the service.
func (i *Inventory) Report(stream agentv1.InventoryService_ReportServer) error {
	ctx := stream.Context()
	c, err := i.Access.authenticate(ctx, i.Now(), identity.Controller)
	if err != nil {
		return err
	}
	var part *store.Inventory // a snapshot that is still arriving
	synced := false
	for {
		m, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := i.Access.check(c, i.Now()); err != nil {
			return status.Error(codes.Unauthenticated, err.Error())
		}
		inv := &store.Inventory{Pods: m.Pods, RemovedPods: m.RemovedPodUids, Services: m.Services, RemovedServices: m.RemovedServices}
		switch {
		case m.Snapshot:
			if part == nil {
				part = &store.Inventory{Complete: true}
			}
			part.Pods, part.Services = append(part.Pods, m.Pods...), append(part.Services, m.Services...)
			if len(part.Pods)+len(part.Services) > maxInventory {
				return status.Error(codes.ResourceExhausted, "the snapshot is too large")
			}
			if !m.SnapshotEnd {
				continue
			}
			inv, part, synced = part, nil, true
		case !synced || part != nil:
			return status.Error(codes.FailedPrecondition, "a snapshot must come first")
		}
		if err := i.Store.ApplyInventory(ctx, c.id.Cluster, inv); err != nil {
			slog.Error("cannot store the inventory", "cluster", c.id.Cluster, "error", err)
			return status.Error(codes.Unavailable, "the inventory cannot be stored now")
		}
		if err := stream.Send(&agentv1.ReportResponse{Sequence: m.Sequence}); err != nil {
			return err
		}
	}
}
