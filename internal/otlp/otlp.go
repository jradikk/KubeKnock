// Package otlp sends log lines to an OpenTelemetry collector, with OTLP over HTTP in
// the JSON encoding. It is an addition to the lines on stdout and never delays them.
package otlp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	queueSize  = 4096
	batchSize  = 256
	batchWait  = 2 * time.Second
	sendTime   = 10 * time.Second
	firstPause = time.Second
	maxPause   = 30 * time.Second
	closeTime  = 3 * time.Second
)

// Config names the collector.
type Config struct {
	Endpoint string // http(s)://host:port, without the path
	CA       []byte // PEM; needed for https
	Service  string // name of the sender
	// Attributes describe the sender, for example its cluster.
	Attributes map[string]string
	// Dial is optional and opens the connections.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	Lost func() // called for each line that is given up
}

// Exporter is an io.Writer that takes one line per Write.
type Exporter struct {
	c        Config
	http     *http.Client
	resource resource
	ch       chan record
	done     chan struct{}
	pause    time.Duration // before the second attempt
}

type value struct {
	String string `json:"stringValue"`
}
type attribute struct {
	Key   string `json:"key"`
	Value value  `json:"value"`
}
type resource struct {
	Attributes []attribute `json:"attributes"`
}
type record struct {
	Time     string `json:"timeUnixNano"`
	Observed string `json:"observedTimeUnixNano"`
	Severity int    `json:"severityNumber"`
	Text     string `json:"severityText"`
	Body     value  `json:"body"`
}
type scopeLogs struct {
	Records []record `json:"logRecords"`
}
type resourceLogs struct {
	Resource resource    `json:"resource"`
	Scopes   []scopeLogs `json:"scopeLogs"`
}
type request struct {
	Logs []resourceLogs `json:"resourceLogs"`
}

// New prepares an exporter. Nothing is sent before Run.
func New(c Config) (*Exporter, error) {
	tr := &http.Transport{DialContext: c.Dial, MaxIdleConns: 1, IdleConnTimeout: time.Minute, TLSHandshakeTimeout: sendTime}
	if strings.HasPrefix(c.Endpoint, "https://") {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(c.CA) {
			return nil, errors.New("no root certificate for the collector")
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	}
	e := &Exporter{c: c, http: &http.Client{Transport: tr, Timeout: sendTime, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		ch: make(chan record, queueSize), done: make(chan struct{}), pause: firstPause}
	e.resource.Attributes = append(e.resource.Attributes, attribute{"service.name", value{c.Service}})
	for k, v := range c.Attributes {
		e.resource.Attributes = append(e.resource.Attributes, attribute{k, value{v}})
	}
	return e, nil
}

// Write never fails and never waits. When the queue is full, the line is lost here,
// but not on stdout.
func (e *Exporter) Write(line []byte) (int, error) {
	now := strconv.FormatInt(time.Now().UnixNano(), 10)
	select {
	case e.ch <- record{now, now, 9, "INFO", value{string(bytes.TrimSpace(line))}}:
	default:
		e.c.Lost()
	}
	return len(line), nil
}

// Run sends until the context ends. Close then sends the rest.
func (e *Exporter) Run(ctx context.Context) {
	defer close(e.done)
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-e.ch:
			e.deliver(ctx, e.batch(ctx, r))
		}
	}
}

func (e *Exporter) batch(ctx context.Context, first record) []record {
	out := []record{first}
	t := time.NewTimer(batchWait)
	defer t.Stop()
	for len(out) < batchSize {
		select {
		case r := <-e.ch:
			out = append(out, r)
		case <-t.C:
			return out
		case <-ctx.Done():
			return out
		}
	}
	return out
}

// deliver tries again while the collector is away. Meanwhile the queue fills, and
// its limit decides what is lost.
func (e *Exporter) deliver(ctx context.Context, b []record) {
	pause, told := e.pause, false
	for {
		again, err := e.send(ctx, b)
		if err == nil {
			if told {
				slog.Info("the collector answers again")
			}
			return
		}
		if !again || ctx.Err() != nil {
			if ctx.Err() == nil {
				slog.Error("the collector refused events", "count", len(b), "error", err)
				e.lose(b)
				return
			}
			e.last(b)
			return
		}
		if !told {
			slog.Warn("the collector does not answer", "error", err)
			told = true
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
		pause = min(2*pause, maxPause)
	}
}

func (e *Exporter) lose(b []record) {
	for range b {
		e.c.Lost()
	}
}

// last is the only attempt after the end.
func (e *Exporter) last(b []record) {
	ctx, cancel := context.WithTimeout(context.Background(), closeTime)
	defer cancel()
	if _, err := e.send(ctx, b); err != nil {
		e.lose(b)
	}
}

// Close sends what is left, after Run has ended. It takes a few seconds at most.
func (e *Exporter) Close() {
	<-e.done
	var b []record
	for {
		select {
		case r := <-e.ch:
			b = append(b, r)
			continue
		default:
		}
		if len(b) > 0 {
			e.last(b)
		}
		return
	}
}

// send makes one attempt and reports whether another makes sense.
func (e *Exporter) send(ctx context.Context, b []record) (again bool, err error) {
	body, err := json.Marshal(request{[]resourceLogs{{e.resource, []scopeLogs{{b}}}}})
	if err != nil {
		return false, err
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(e.c.Endpoint, "/")+"/v1/logs", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	q.Header.Set("Content-Type", "application/json")
	r, err := e.http.Do(q)
	if err != nil {
		return true, err
	}
	defer r.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64<<10))
	switch r.StatusCode {
	case http.StatusOK:
		return false, nil
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout: // as the protocol says
		return true, fmt.Errorf("status %d", r.StatusCode)
	}
	return false, fmt.Errorf("status %d", r.StatusCode)
}
