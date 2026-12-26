// Command controller runs once per managed cluster. It reports its pods and Services
// to the server and puts sidecars into new pods.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/yaml"

	"kubeknock/internal/config"
	agentv1 "kubeknock/internal/gen/agent/v1"
	"kubeknock/internal/inject"
	"kubeknock/internal/inventory"
	"kubeknock/internal/kube"
	"kubeknock/internal/link"
	"kubeknock/internal/product"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	var c link.Config
	flag.StringVar(&c.Address, "server", "", "host:port of the server")
	flag.StringVar(&c.Cluster, "cluster", "", "name of this cluster, as registered on the server")
	flag.StringVar(&c.CAFile, "ca-file", "", "root certificates of the server")
	flag.StringVar(&c.TokenFile, "token-file", "", "projected ServiceAccount token")
	addr := flag.String("metrics", ":9466", "address for metrics and health")
	var w webhook
	flag.StringVar(&w.template, "sidecar", "", "file that describes the sidecar; empty: there are none")
	flag.StringVar(&w.addr, "webhook", ":9443", "address for the admission webhooks")
	flag.StringVar(&w.certs, "webhook-certs", "", "directory with tls.crt and tls.key")
	flag.Parse()
	c.Role, c.Now = agentv1.Role_ROLE_CONTROLLER, time.Now
	if err := run(ctx, c, *addr, w); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

type webhook struct{ template, addr, certs string }

// load returns the sidecar of this cluster and the agent mode of every namespace.
func (w *webhook) load(caFile string) (*inject.Template, func(string) string, error) {
	if w.template == "" {
		return nil, func(string) string { return config.DaemonSet }, nil
	}
	b, err := os.ReadFile(w.template)
	if err != nil {
		return nil, nil, err
	}
	t := &inject.Template{}
	if err := yaml.UnmarshalStrict(b, t); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", w.template, err)
	}
	c, err := config.Parse([]byte(t.Config)) // a mistake must show here, not in every pod
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", w.template, err)
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, nil, err
	}
	t.CA = string(ca)
	return t, c.Agent.ModeOf, nil
}

func (w *webhook) serve(t *inject.Template) error {
	mux := http.NewServeMux()
	t.Routes(mux)
	s := &http.Server{Addr: w.addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { // read again, because it can be renewed
			c, err := tls.LoadX509KeyPair(filepath.Join(w.certs, "tls.crt"), filepath.Join(w.certs, "tls.key"))
			return &c, err
		}}}
	return s.ListenAndServeTLS("", "")
}

func run(ctx context.Context, c link.Config, addr string, w webhook) error {
	if c.Address == "" || c.Cluster == "" || c.CAFile == "" || c.TokenFile == "" {
		return errors.New("-server, -cluster, -ca-file and -token-file are required")
	}
	template, modeOf, err := w.load(c.CAFile)
	if err != nil {
		return err
	}
	rc, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	rc.UserAgent = product.Slug() + "-controller/" + product.Version
	client, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return err
	}
	meta, err := metadata.NewForConfig(rc)
	if err != nil {
		return err
	}
	inv := inventory.New()
	src, err := kube.New(client, meta, inv, modeOf)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var ready atomic.Bool
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			http.Error(w, "the Kubernetes API was not read yet", http.StatusServiceUnavailable)
		}
	})
	s := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	defer s.Close()
	go func() {
		if err := s.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			cancel(fmt.Errorf("metrics: %w", err))
		}
	}()
	if template != nil {
		go func() { cancel(fmt.Errorf("webhooks: %w", w.serve(template))) }()
	}
	slog.Info("starting", "version", product.Version, "cluster", c.Cluster, "server", c.Address)
	r := &link.Reporter{Creds: link.NewCredentials(c), Inv: inv}
	err = src.Run(ctx, func() {
		ready.Store(true)
		go r.Run(ctx)
	})
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	return err
}
