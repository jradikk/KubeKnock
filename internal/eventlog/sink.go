package eventlog

import (
	"context"
	"log/slog"
	"time"

	"kubeknock/internal/ocsf"
)

const sinkBuffer = 8192

// Sink writes events in the background, so that a slow log collector never delays
// a connection.
type Sink struct {
	w    *ocsf.Writer
	lost func()
	ch   chan *ocsf.Event
}

// NewSink returns a sink. It calls lost for every event that could not be written.
func NewSink(w *ocsf.Writer, lost func()) *Sink {
	return &Sink{w, lost, make(chan *ocsf.Event, sinkBuffer)}
}

// Add never blocks.
func (s *Sink) Add(e *ocsf.Event) {
	select {
	case s.ch <- e:
	default:
		s.lost()
	}
}

func (s *Sink) write(e *ocsf.Event) {
	if err := s.w.Write(e); err != nil {
		s.lost()
		slog.Error("cannot write an event", "error", err)
	}
}

// Run writes events, and flushes the logger, until the context ends.
func (s *Sink) Run(ctx context.Context, log *Logger, interval time.Duration) error {
	t := time.NewTicker(max(interval/10, time.Second))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-s.ch:
			s.write(e)
		case now := <-t.C:
			log.Flush(now, false)
		}
	}
}

// Close writes what is left. Nothing else may use the sink any more.
func (s *Sink) Close(log *Logger) {
	s.drain()
	log.Flush(time.Now(), true)
	s.drain()
}

func (s *Sink) drain() {
	for len(s.ch) > 0 {
		s.write(<-s.ch)
	}
}
