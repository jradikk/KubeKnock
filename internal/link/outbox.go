package link

import (
	"log/slog"
	"slices"
	"time"

	"kubeknock/internal/convert"
	agentv1 "kubeknock/internal/gen/agent/v1"
	"kubeknock/internal/hold"
)

const (
	attemptBatch = 500
	// attemptPause collects further attempts after a report. The first one after a
	// quiet time is sent at once.
	attemptPause = 500 * time.Millisecond
	// attemptLimit is for pods that were deleted before the server heard of them.
	attemptLimit = 10 * time.Minute
)

// outbox sends the attempts of one connection, one report at a time, and puts back
// what the server has not confirmed.
type outbox struct {
	*hold.Attempts
	open   bool // the server has answered
	seq    uint64
	flight []*hold.Attempt
	pause  <-chan time.Time
}

func (o *outbox) ready() <-chan struct{} {
	if o.Attempts == nil || !o.open || o.flight != nil || o.pause != nil {
		return nil
	}
	return o.Fresh()
}

func (o *outbox) next() *agentv1.SyncRequest {
	if o.flight = o.Take(attemptBatch); len(o.flight) == 0 {
		o.flight = nil
		return nil
	}
	o.seq++
	r := &agentv1.AttemptReport{Sequence: o.seq}
	for _, a := range o.flight {
		r.Attempts = append(r.Attempts, convert.Attempt(a))
	}
	return &agentv1.SyncRequest{Message: &agentv1.SyncRequest_Attempts{Attempts: r}}
}

func (o *outbox) stored(ack *agentv1.AttemptAck, now time.Time) {
	if o.flight == nil || ack.Sequence != o.seq {
		return
	}
	var again []*hold.Attempt
	for _, a := range o.flight {
		if !slices.Contains(ack.UnknownPodUids, a.PodUID) {
			continue
		}
		if now.Sub(a.Last) > attemptLimit {
			slog.Warn("the server does not know a pod whose connection needed an approval; its request is lost", "pod", a.PodUID, "peer", a.Peer)
			continue
		}
		again = append(again, a)
	}
	o.flight, o.pause = nil, time.After(attemptPause)
	o.Return(again)
}

func (o *outbox) giveBack() {
	if o.flight != nil {
		o.Return(o.flight)
		o.flight = nil
	}
}
