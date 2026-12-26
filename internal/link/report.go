package link

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/inventory"
)

const (
	batchObjects = 500
	batchDelay   = 50 * time.Millisecond
	ackLimit     = 30 * time.Second
)

// Reporter sends the inventory of a cluster to the server.
type Reporter struct {
	Creds *Credentials
	Inv   *inventory.Store
}

// Run reports until the context ends. After each new connection the server gets
// everything again, so nothing that was missed can stay wrong.
func (r *Reporter) Run(ctx context.Context) {
	wait := minBackoff
	for ctx.Err() == nil {
		start := time.Now()
		err := r.session(ctx)
		if ctx.Err() != nil {
			return
		}
		if status.Code(err) == codes.Unauthenticated {
			r.Creds.Forget()
		}
		if err == nil || time.Since(start) > maxBackoff {
			wait = minBackoff
		}
		if err != nil {
			slog.Warn("cannot report the inventory", "error", err, "retry", wait.String())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait/2 + rand.N(wait/2+1)):
		}
		wait = min(wait*2, maxBackoff)
	}
}

// sent is what the server has. The inventory never changes an object in place, so
// comparing pointers is enough.
type sent struct {
	pods     map[string]*inventory.Pod
	services map[apiKey]*inventory.Service
}
type apiKey struct{ namespace, name string }

func (r *Reporter) session(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn, until, err := r.Creds.Connect(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stream, err := agentv1.NewInventoryServiceClient(conn).Report(ctx)
	if err != nil {
		return err
	}
	acks, errc := make(chan uint64, 1), make(chan error, 1)
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				errc <- err
				return
			}
			select {
			case acks <- m.Sequence:
			case <-ctx.Done():
				return
			}
		}
	}()
	renew := time.NewTimer(until.Sub(r.Creds.c.Now()))
	defer renew.Stop()
	have := sent{map[string]*inventory.Pod{}, map[apiKey]*inventory.Service{}}
	seq, snapshot := uint64(0), true
	for {
		changed := r.Inv.Changed()
		msgs := r.diff(&have, snapshot)
		for _, m := range msgs {
			seq++
			m.Sequence = seq
			if err := stream.Send(m); err != nil {
				return <-errc // the real reason comes from the receiving side
			}
			if m.Snapshot && !m.SnapshotEnd {
				continue // only the last part is confirmed
			}
			if err := awaitAck(ctx, acks, errc, seq); err != nil {
				return err
			}
		}
		snapshot = false
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errc:
			return err
		case <-renew.C:
			return nil
		case <-changed:
		}
		select { // collect a burst of changes
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(batchDelay):
		}
	}
}

func awaitAck(ctx context.Context, acks <-chan uint64, errc <-chan error, want uint64) error {
	t := time.NewTimer(ackLimit)
	defer t.Stop()
	for {
		select {
		case got := <-acks:
			if got >= want {
				return nil
			}
		case err := <-errc:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return errors.New("the server does not confirm the inventory")
		}
	}
}

// diff returns the messages that bring the server up to date, and updates have.
func (r *Reporter) diff(have *sent, snapshot bool) (out []*agentv1.ReportRequest) {
	cur, n := &agentv1.ReportRequest{Snapshot: snapshot}, 0
	full := func() {
		if n++; n >= batchObjects {
			out = append(out, cur)
			cur, n = &agentv1.ReportRequest{Snapshot: snapshot}, 0
		}
	}
	pods, services := r.Inv.All()
	seenPods, seenServices := map[string]*inventory.Pod{}, map[apiKey]*inventory.Service{}
	for _, p := range pods {
		seenPods[p.UID] = p
		if have.pods[p.UID] != p {
			cur.Pods = append(cur.Pods, wirePod(p))
			full()
		}
	}
	for _, s := range services {
		k := apiKey{s.Namespace, s.Name}
		seenServices[k] = s
		if old := have.services[k]; old == nil || !sameAddrs(old, s) { // endpoints are not reported
			cur.Services = append(cur.Services, wireService(s))
			full()
		}
	}
	for uid := range have.pods {
		if seenPods[uid] == nil {
			cur.RemovedPodUids = append(cur.RemovedPodUids, uid)
			full()
		}
	}
	for k := range have.services {
		if seenServices[k] == nil {
			cur.RemovedServices = append(cur.RemovedServices, &apiv1.ObjectRef{Namespace: k.namespace, Name: k.name})
			full()
		}
	}
	have.pods, have.services = seenPods, seenServices
	if n > 0 || snapshot {
		cur.SnapshotEnd = snapshot
		out = append(out, cur)
	}
	return out
}

func sameAddrs(a, b *inventory.Service) bool {
	if len(a.IPs) != len(b.IPs) {
		return false
	}
	for i := range a.IPs {
		if a.IPs[i] != b.IPs[i] {
			return false
		}
	}
	return true
}

func wirePod(p *inventory.Pod) *agentv1.Pod {
	w := &agentv1.Pod{Uid: p.UID, Namespace: p.Namespace, Name: p.Name, Node: p.Node, ServiceAccount: p.ServiceAccount,
		Workload: &apiv1.Workload{Kind: p.Workload.Kind, Name: p.Workload.Name}, Labels: p.Labels, HostNetwork: p.HostNetwork}
	for _, ip := range p.IPs {
		w.Ips = append(w.Ips, ip.String())
	}
	return w
}

func wireService(s *inventory.Service) *agentv1.Service {
	w := &agentv1.Service{Namespace: s.Namespace, Name: s.Name}
	for _, ip := range s.IPs {
		w.Ips = append(w.Ips, ip.String())
	}
	return w
}
