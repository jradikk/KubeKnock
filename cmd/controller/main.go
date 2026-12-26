// Command controller runs once per managed cluster and reports its pods and
// Services to the server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"

	agentv1 "kubeknock/internal/gen/agent/v1"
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
	flag.Parse()
	c.Role, c.Now = agentv1.Role_ROLE_CONTROLLER, time.Now
	if err := run(ctx, c, *addr); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, c link.Config, addr string) error {
	if c.Address == "" || c.Cluster == "" || c.CAFile == "" || c.TokenFile == "" {
		return errors.New("-server, -cluster, -ca-file and -token-file are required")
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
	src, err := kube.New(client, meta, inv)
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
