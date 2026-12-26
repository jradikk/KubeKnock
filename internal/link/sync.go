package link

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"kubeknock/internal/convert"
	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/hold"
	"kubeknock/internal/inventory"
	"kubeknock/internal/policy"
)

// Snapshot is a complete set of rules from the server.
type Snapshot struct {
	Revision string
	Policy   *policy.Policy
	Pods     map[string]bool // the pods that the rules were selected for
	// Only for sidecars: the pod itself, nil if the server does not know it yet, and
	// the peers that the rules name.
	Self     *inventory.Pod
	Peers    []*inventory.Pod
	Services []*inventory.Service
}

// Syncer keeps the rules of an agent up to date.
type Syncer struct {
	Creds     *Credentials
	Interval  time.Duration
	CacheFile string // empty: keep the rules in memory only
	Status    func() *agentv1.AgentStatus
	// Apply gets every new snapshot, one at a time.
	Apply func(*Snapshot)
	// Connected is called when the connection to the server comes or goes.
	Connected func(bool)
	// Attempts are held connections that need an approval. nil: never any.
	Attempts *hold.Attempts
	// Stats are the counts of all connections. nil: they are not sent.
	Stats *hold.Attempts
	// Resolvers are the DNS servers of the pod. Only sidecars send them.
	Resolvers []string

	revision string
	rules    map[string]*apiv1.Rule
}

// LoadCache applies the rules from the last run. The agent calls it before Run, to
// enforce them before the server answers. false means that there are none.
func (s *Syncer) LoadCache() (bool, error) {
	if s.CacheFile == "" {
		return false, nil
	}
	b, err := os.ReadFile(s.CacheFile)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	u := &agentv1.Update{}
	if err := proto.Unmarshal(b, u); err != nil {
		return false, fmt.Errorf("cached rules: %w", err)
	}
	return true, s.update(u, false)
}

// Run follows the server until the context ends. While there is no connection, the
// last rules stay in force.
func (s *Syncer) Run(ctx context.Context) {
	wait := minBackoff
	for ctx.Err() == nil {
		start := time.Now()
		err := s.session(ctx)
		s.Connected(false)
		if ctx.Err() != nil {
			return
		}
		if status.Code(err) == codes.Unauthenticated {
			s.Creds.Forget()
		}
		if err == nil || time.Since(start) > maxBackoff {
			wait = minBackoff
		}
		if err != nil {
			slog.Warn("no connection to the server; the last rules stay in force", "error", err, "retry", wait.String())
		}
		// Spread the agents out, so that they do not all return at the same moment.
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait/2 + rand.N(wait/2+1)):
		}
		wait = min(wait*2, maxBackoff)
	}
}

// session handles one connection. It returns nil when it is time to renew.
func (s *Syncer) session(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn, until, err := s.Creds.Connect(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stream, err := agentv1.NewAgentServiceClient(conn).Sync(ctx)
	if err != nil {
		return err
	}
	in, errc := make(chan *agentv1.SyncResponse), make(chan error, 1)
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				errc <- err
				return
			}
			select {
			case in <- m:
			case <-ctx.Done():
				return
			}
		}
	}()
	poll := func() error {
		err := stream.Send(&agentv1.SyncRequest{Message: &agentv1.SyncRequest_Poll{Poll: &agentv1.Poll{Revision: s.revision, Status: s.Status(), Resolvers: s.Resolvers}}})
		if err != nil {
			return <-errc // the real reason comes from the receiving side
		}
		return nil
	}
	if err := poll(); err != nil {
		return err
	}
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	renew := time.NewTimer(until.Sub(s.Creds.c.Now()))
	defer renew.Stop()
	out := &outbox{Attempts: s.Attempts}
	defer out.giveBack()
	stats := &outbox{Attempts: s.Stats, stats: true}
	defer stats.giveBack()
	answered, first := true, true
	waiting := time.Now()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errc:
			return err
		case <-renew.C:
			return nil
		case <-t.C:
			if !answered && time.Since(waiting) > max(3*s.Interval, callTimeout) {
				return errors.New("the server does not answer")
			}
			if answered {
				answered, waiting = false, time.Now()
			}
			if err := poll(); err != nil {
				return err
			}
		case <-out.ready():
			if m := out.next(); m != nil {
				if err := stream.Send(m); err != nil {
					return <-errc
				}
			}
		case <-out.pause:
			out.pause = nil
		case <-stats.ready():
			if m := stats.next(); m != nil {
				if err := stream.Send(m); err != nil {
					return <-errc
				}
			}
		case <-stats.pause:
			stats.pause = nil
		case m := <-in:
			if ack := m.GetAttemptsStored(); ack != nil {
				out.stored(ack, time.Now())
				continue
			}
			if ack := m.GetConnectionsStored(); ack != nil {
				stats.stored(ack, time.Now())
				continue
			}
			answered = true
			if first {
				first = false
				s.Connected(true)
				out.open, stats.open = true, true
			}
			if u := m.GetUpdate(); u != nil {
				if err := s.update(u, true); err != nil {
					// Ask for a snapshot next time, and keep what we have.
					s.revision = ""
					slog.Error("the new rules cannot be used; the old ones stay in force", "error", err)
				}
			}
		}
	}
}

// update applies a snapshot or a delta, completely or not at all.
func (s *Syncer) update(u *agentv1.Update, save bool) error {
	next := map[string]*apiv1.Rule{}
	if u.Base != "" {
		if u.Base != s.revision {
			return fmt.Errorf("update for revision %.8s, but we have %.8s", u.Base, s.revision)
		}
		for k, v := range s.rules {
			next[k] = v
		}
	}
	for _, id := range u.RemovedRuleIds {
		delete(next, id)
	}
	for _, r := range u.Rules {
		next[r.Id] = r
	}
	snap := &Snapshot{Revision: u.Revision, Policy: &policy.Policy{}, Pods: map[string]bool{}}
	full := &agentv1.Update{Revision: u.Revision, Modes: u.Modes, Exemptions: u.Exemptions, PodUids: u.PodUids, Self: u.Self, Peers: u.Peers, Services: u.Services}
	for _, r := range next {
		c, err := convert.Rule(r)
		if err != nil {
			return err
		}
		snap.Policy.Rules, full.Rules = append(snap.Policy.Rules, c), append(full.Rules, r)
	}
	for _, m := range u.Modes {
		c, err := convert.Mode(m)
		if err != nil {
			return err
		}
		snap.Policy.Modes = append(snap.Policy.Modes, c)
	}
	for _, e := range u.Exemptions {
		c, err := convert.Exemption(e)
		if err != nil {
			return err
		}
		snap.Policy.Exemptions = append(snap.Policy.Exemptions, c)
	}
	for _, p := range u.PodUids {
		snap.Pods[p] = true
	}
	if u.Self != nil {
		snap.Self = convert.Pod(u.Self)
	}
	for _, p := range u.Peers {
		snap.Peers = append(snap.Peers, convert.Pod(p))
	}
	for _, v := range u.Services {
		snap.Services = append(snap.Services, convert.Service(v))
	}
	s.rules, s.revision = next, u.Revision
	s.Apply(snap)
	if save && s.CacheFile != "" {
		if err := writeCache(s.CacheFile, full); err != nil {
			slog.Error("the rules cannot be saved for the next start", "error", err)
		}
	}
	return nil
}

func writeCache(path string, u *agentv1.Update) error {
	b, err := proto.Marshal(u)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".rules-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after the rename, as it should
	_, err = f.Write(b)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// RemoveCache deletes the saved rules. The directory goes only if nothing else is in it.
func RemoveCache(path string) error {
	left, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".rules-*")) // of a crash while writing
	for _, f := range append(left, path) {
		if e := os.Remove(f); !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	_ = os.Remove(filepath.Dir(path))
	return err
}
