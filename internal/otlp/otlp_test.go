package otlp

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type collector struct {
	mu     sync.Mutex
	bodies []string
	names  map[string]string
	answer atomic.Int32
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	if s := int(c.answer.Load()); s != 200 {
		w.WriteHeader(s)
		return
	}
	var q request
	if r.URL.Path != "/v1/logs" || r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(b, &q) != nil {
		w.WriteHeader(400)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, a := range q.Logs[0].Resource.Attributes {
		c.names[a.Key] = a.Value.String
	}
	for _, x := range q.Logs[0].Scopes[0].Records {
		c.bodies = append(c.bodies, x.Body.String)
	}
}

func (c *collector) count() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.bodies) }

func start(t *testing.T, secure bool) (*collector, *Exporter, *atomic.Int64, func()) {
	t.Helper()
	c := &collector{names: map[string]string{}}
	c.answer.Store(200)
	s := httptest.NewUnstartedServer(c)
	var lost atomic.Int64
	cfg := Config{Service: "agent", Attributes: map[string]string{"k8s.cluster.name": "c1"}, Lost: func() { lost.Add(1) }}
	if secure {
		s.StartTLS()
		cfg.CA = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	cfg.Endpoint = s.URL
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.pause = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	go e.Run(ctx)
	return c, e, &lost, func() { cancel(); e.Close() }
}

func wait(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timeout")
		}
	}
}

func TestDelivers(t *testing.T) {
	for _, secure := range []bool{false, true} {
		c, e, lost, stop := start(t, secure)
		for i := range 2*batchSize + 10 {
			fmt.Fprintf(e, "{\"n\":%d}\n", i)
		}
		wait(t, func() bool { return c.count() >= 2*batchSize })
		stop() // also sends the unfinished batch
		if c.count() != 2*batchSize+10 || lost.Load() != 0 || c.bodies[1] != `{"n":1}` || c.names["service.name"] != "agent" || c.names["k8s.cluster.name"] != "c1" {
			t.Errorf("secure %v: %d lines, %d lost, %v", secure, c.count(), lost.Load(), c.names)
		}
	}
}

func TestCollectorAway(t *testing.T) {
	c, e, lost, stop := start(t, false)
	c.answer.Store(503)
	for range batchSize {
		fmt.Fprintln(e, "{}")
	}
	time.Sleep(50 * time.Millisecond)
	for range queueSize + 100 { // one batch is with the sender, the rest does not fit
		fmt.Fprintln(e, "{}")
	}
	if n := lost.Load(); n != 100 {
		t.Errorf("%d lines lost, want 100", n)
	}
	c.answer.Store(200)
	wait(t, func() bool { return c.count() == batchSize+queueSize })
	c.answer.Store(400) // would never succeed
	fmt.Fprintln(e, "{}")
	wait(t, func() bool { return lost.Load() == 101 })
	stop()
}

func TestNeedsRoot(t *testing.T) {
	if _, err := New(Config{Endpoint: "https://x"}); err == nil {
		t.Error("https without a root certificate was accepted")
	}
}
