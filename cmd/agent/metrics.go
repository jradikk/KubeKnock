package main

import (
	"context"
	"kubeknock/internal/hold"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"kubeknock/internal/eventlog"
	"kubeknock/internal/node"
	"kubeknock/internal/ocsf"
	"kubeknock/internal/product"
	"kubeknock/internal/rules"
)

type metrics struct {
	reg                                 *prometheus.Registry
	decisions                           *prometheus.CounterVec
	latency                             prometheus.Histogram
	pods                                *prometheus.GaugeVec
	tampered, late                      prometheus.Gauge
	installed, valid, ruleNum, detached prometheus.Gauge
	connected, expires                  prometheus.Gauge
	dropped                             prometheus.Counter
}

func newMetrics() *metrics {
	ns := product.Slug() + "_agent"
	g := func(name, help string) prometheus.Gauge {
		return prometheus.NewGauge(prometheus.GaugeOpts{Namespace: ns, Name: name, Help: help})
	}
	m := &metrics{reg: prometheus.NewRegistry(),
		decisions: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "decisions_total", Help: "New connections by verdict, and by the verdict of restrictive mode."}, []string{"verdict", "would_be"}),
		latency:   prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: ns, Name: "decision_seconds", Help: "Time to decide a connection.", Buckets: prometheus.ExponentialBuckets(5e-6, 3, 13)}),
		pods:      prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: ns, Name: "pods", Help: "Pods of this node by state."}, []string{"state"}),
		tampered:  g("restored_rules", "Times that changed rules were restored since the start."),
		late:      g("late_pods", "Pods that started unprotected since the start."),
		installed: g("cni_installed", "1 if the CNI plugin is installed."),
		valid:     g("rules_valid", "1 if the last change of the rules was accepted."),
		ruleNum:   g("rules", "Rules in force, for all workloads."),
		connected: g("server_connected", "1 if the server answers."),
		expires:   g("certificate_expiry_timestamp_seconds", "When the current certificate expires."),
		detached:  g("detached", "1 if somebody detached this node on purpose."),
		dropped:   prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "events_dropped_total", Help: "Log events lost because the output was too slow."})}
	m.reg.MustRegister(m.decisions, m.latency, m.pods, m.tampered, m.late, m.installed, m.valid, m.ruleNum, m.detached, m.connected, m.expires, m.dropped, collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return m
}

func (m *metrics) handler() http.Handler { return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{}) }

// Decision implements agent.Recorder.
func (m *metrics) Decision(a, wouldBe rules.Action, d time.Duration) {
	m.decisions.WithLabelValues(string(a), string(wouldBe)).Inc()
	m.latency.Observe(d.Seconds())
}

func (m *metrics) sync(s node.Status) {
	m.pods.WithLabelValues("protected").Set(float64(s.Attached))
	m.pods.WithLabelValues("failed").Set(float64(s.Failed))
	m.tampered.Set(float64(s.Tampered))
	m.late.Set(float64(s.Late))
}

func (m *metrics) cni(err error) { m.installed.Set(flag01(err == nil)) }

func (m *metrics) holding(t *hold.Table) {
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Namespace: product.Slug() + "_agent", Name: "held_connections", Help: "Connections that wait for an approval."}, func() float64 { return float64(t.Len()) }))
}

func (m *metrics) server(up bool, expires time.Time) {
	m.connected.Set(flag01(up))
	if !expires.IsZero() {
		m.expires.Set(float64(expires.Unix()))
	}
}

// policy records a change of the rules. After an error the old ones stay in force.
func (m *metrics) policy(n int, err error) {
	m.valid.Set(flag01(err == nil))
	if err == nil {
		m.ruleNum.Set(float64(n))
	}
}

func flag01(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// sink writes events in the background, so that a slow log collector never delays
// a connection.
type sink struct {
	w  *ocsf.Writer
	m  *metrics
	ch chan *ocsf.Event
}

func newSink(w *ocsf.Writer, m *metrics) *sink {
	return &sink{w, m, make(chan *ocsf.Event, eventBuffer)}
}

func (s *sink) add(e *ocsf.Event) {
	select {
	case s.ch <- e:
	default:
		s.m.dropped.Inc()
	}
}

func (s *sink) write(e *ocsf.Event) {
	if err := s.w.Write(e); err != nil {
		s.m.dropped.Inc()
		slog.Error("cannot write an event", "error", err)
	}
}

func (s *sink) run(ctx context.Context, log *eventlog.Logger, interval time.Duration) error {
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

// close writes what is left. Nothing else may use the sink any more.
func (s *sink) close(log *eventlog.Logger) {
	s.drain()
	log.Flush(time.Now(), true)
	s.drain()
}

func (s *sink) drain() {
	for len(s.ch) > 0 {
		s.write(<-s.ch)
	}
}
