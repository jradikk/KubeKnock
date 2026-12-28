// Command server is the central server: rules, history, identities and the API.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	"kubeknock/internal/config"
	agentv1 "kubeknock/internal/gen/agent/v1"
	"kubeknock/internal/identity"
	"kubeknock/internal/link"
	"kubeknock/internal/product"
	"kubeknock/internal/server"
	"kubeknock/internal/store"
	"kubeknock/internal/ui"
)

const (
	startLimit = 2 * time.Minute // for the database to become reachable
	stopLimit  = 10 * time.Second
	// Kubernetes tells the nodes and this server at the same time that it ends. Until
	// every node knows, new connections still arrive and would hang.
	drain = 5 * time.Second
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	term, done := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer done()
	defer context.AfterFunc(term, func() {
		slog.Info("stopping soon", "in", drain.String())
		time.AfterFunc(drain, stop)
	})()
	path := flag.String("config", "/etc/server/server.yaml", "configuration file")
	version := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *version {
		fmt.Println(product.Name, product.Version)
		return
	}
	if err := run(ctx, *path); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func secret(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(bytes.TrimSpace(b)), err
}

func loadCA(c *config.Server) (*identity.CA, error) {
	cert, err := os.ReadFile(c.CA.CertFile)
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(c.CA.KeyFile)
	if err != nil {
		return nil, err
	}
	var bundle []byte
	if c.CA.BundleFile != "" {
		if bundle, err = os.ReadFile(c.CA.BundleFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	ca, err := identity.NewCA(c.TrustDomain, cert, key, bundle, time.Now)
	if err != nil {
		return nil, err
	}
	ca.Leaf = c.CA.CertificateLifetime.Duration
	return ca, nil
}

func openStore(ctx context.Context, url string) (*store.Store, error) {
	ctx, cancel := context.WithTimeout(ctx, startLimit)
	defer cancel()
	for {
		st, err := store.Open(ctx, url)
		if err == nil {
			return st, nil
		}
		slog.Warn("the database is not ready", "error", err)
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(2 * time.Second):
		}
	}
}

// ownCertificate returns the server's certificate and replaces it at half its life.
func ownCertificate(ca *identity.CA, names []string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	var mu sync.Mutex
	var cur *tls.Certificate
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if cur != nil && time.Until(cur.Leaf.NotAfter) > cur.Leaf.NotAfter.Sub(identity.IssuedAt(cur.Leaf))/2 {
			return cur, nil
		}
		n, err := ca.ServerCertificate(names)
		if err != nil {
			if cur != nil && time.Now().Before(cur.Leaf.NotAfter) {
				slog.Error("cannot renew the server's certificate", "error", err)
				return cur, nil
			}
			return nil, err
		}
		cur = n
		return cur, nil
	}
}

// logins returns the ways to log in, and the pages that they need.
func logins(c *config.Server, st *store.Store) (auth server.Authenticators, bootstrap *server.BootstrapAdmin, routes []func(*http.ServeMux), err error) {
	if f := c.BootstrapAdmin.TokenFile; f != "" {
		token, err := secret(f)
		if err != nil {
			return nil, nil, nil, err
		}
		b, err := server.NewBootstrapAdmin(token)
		if err != nil {
			return nil, nil, nil, err
		}
		auth, bootstrap = append(auth, b), b
	}
	o := c.OIDC
	if o.Issuer == "" {
		return auth, bootstrap, []func(*http.ServeMux){server.LoginRoutes(false, bootstrap)}, nil
	}
	oc := server.OIDCConfig{Issuer: o.Issuer, ClientID: o.ClientID, Audiences: o.Audiences, Scopes: o.Scopes, UsernameClaim: o.UsernameClaim, GroupsClaim: o.GroupsClaim, URL: o.URL}
	if o.ClientSecretFile != "" {
		if oc.ClientSecret, err = secret(o.ClientSecretFile); err != nil {
			return nil, nil, nil, err
		}
	}
	if o.CAFile != "" {
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, nil, nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, nil, nil, fmt.Errorf("%s has no certificate", o.CAFile)
		}
		oc.Client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	}
	x, err := server.NewOIDC(oc, st.GrantsFor)
	if err != nil {
		return nil, nil, nil, err
	}
	return append(auth, x), bootstrap, []func(*http.ServeMux){x.Routes, server.LoginRoutes(true, bootstrap)}, nil
}

func webhooks(c *config.Server, st *store.Store) (*server.Webhooks, error) {
	w := &server.Webhooks{Store: st, Client: server.NewWebhookClient()}
	for _, h := range c.Webhooks {
		s, err := secret(h.SecretFile)
		if err != nil {
			return nil, err
		}
		key, err := server.WebhookKey(s)
		if err != nil {
			return nil, fmt.Errorf("webhook %s: %w", h.Name, err)
		}
		w.Hooks = append(w.Hooks, server.Webhook{Name: h.Name, URL: h.URL, Secret: key})
	}
	return w, nil
}

// alerts returns nil without a key, because the secrets of destinations need one.
func alerts(c *config.Server, st *store.Store) (*server.Alerts, error) {
	if c.SecretKeyFile == "" {
		slog.Warn("alerts are off: secretKeyFile is not set")
		return nil, nil
	}
	s, err := secret(c.SecretKeyFile)
	if err != nil {
		return nil, err
	}
	seal, err := server.NewSealer(s)
	if err != nil {
		return nil, err
	}
	return &server.Alerts{Store: st, Seal: seal, Client: server.NewWebhookClient(), URL: c.URL}, nil
}

func run(ctx context.Context, path string) error {
	c, err := config.LoadServer(path)
	if err != nil {
		return err
	}
	url, err := secret(c.Database.URLFile)
	if err != nil {
		return err
	}
	ca, err := loadCA(c)
	if err != nil {
		return err
	}
	st, err := openStore(ctx, url)
	if err != nil {
		return err
	}
	defer st.Close()
	acc := server.NewAccess(st, c.TrustDomain)
	if err := acc.Reload(ctx); err != nil {
		return err
	}
	state := server.NewState(st, acc)

	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: ownCertificate(ca, c.Agents.Names),
		// Enrolment works without a certificate. Every other call checks for one.
		ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: ca.Roots()})),
		grpc.MaxRecvMsgSize(link.MaxMessage), grpc.MaxSendMsgSize(link.MaxMessage), grpc.MaxConcurrentStreams(16),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second}),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}))
	agentv1.RegisterEnrollmentServiceServer(g, &server.Enrollment{Access: acc, CA: ca, Now: time.Now})
	agentv1.RegisterAgentServiceServer(g, &server.Agents{Access: acc, State: state, Store: st, Now: time.Now})
	agentv1.RegisterInventoryServiceServer(g, &server.Inventory{Access: acc, Store: st, Now: time.Now})
	l, err := net.Listen("tcp", c.Agents.Address)
	if err != nil {
		return err
	}
	auth, bootstrap, routes, err := logins(c, st)
	if err != nil {
		return err
	}
	a := &server.API{Store: st}
	if a.Alerts, err = alerts(c, st); err != nil {
		return err
	}
	if c.MCP.Enabled {
		a.MCPURL = c.URL + "/mcp"
		o := &server.OAuth{Store: st, URL: c.URL, Life: c.MCP.LoginLifetime.Duration, Bootstrap: bootstrap}
		if c.OIDC.Issuer != "" {
			o.Grants = st.GrantsFor
		}
		if c.MCP.ClientDocuments {
			o.Documents = server.NewClientDocuments()
		}
		routes = append(routes, o.Routes(auth), server.NewMCP(a, o).Routes)
	}
	if c.UI.Enabled {
		routes = append(routes, ui.Routes)
	}
	h, err := server.NewHandler(ctx, a, auth, st.Ping, routes...)
	if err != nil {
		return err
	}
	hooks, err := webhooks(c, st)
	if err != nil {
		return err
	}
	var local *server.LocalCluster
	if o := c.LocalCluster; o.Name != "" {
		if local, err = server.NewLocalCluster(st, store.Cluster{Name: o.Name, AgentNamespace: o.AgentNamespace, AgentAccount: o.AgentServiceAccount, ControllerAccount: o.ControllerServiceAccount}); err != nil {
			return err
		}
	}
	api := &http.Server{Addr: c.API.Address, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: time.Minute, WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}
	mm := http.NewServeMux()
	mm.Handle("GET /metrics", promhttp.Handler())
	metrics := &http.Server{Addr: c.Metrics.Address, Handler: mm, ReadHeaderTimeout: 5 * time.Second}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	start := func(what string, fn func() error) {
		wg.Go(func() {
			if err := fn(); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
				cancel(fmt.Errorf("%s: %w", what, err))
			}
		})
	}
	start("changes", func() error { state.Run(ctx); return nil })
	if local != nil {
		start("own cluster", func() error { local.Run(ctx); return nil })
	}
	start("webhooks", func() error { hooks.Run(ctx); return nil })
	if a.Alerts != nil {
		start("alerts", func() error { a.Alerts.Run(ctx); return nil })
	}
	start("statistics", func() error { server.CleanStats(ctx, st); return nil })
	start("agents", func() error { return g.Serve(l) })
	start("API", func() error {
		if c.API.CertFile != "" {
			return api.ListenAndServeTLS(c.API.CertFile, c.API.KeyFile)
		}
		return api.ListenAndServe()
	})
	start("metrics", metrics.ListenAndServe)
	slog.Info("started", "version", product.Version, "agents", c.Agents.Address, "api", c.API.Address, "names", strings.Join(c.Agents.Names, ","))
	<-ctx.Done()
	slog.Info("stopping")
	// Agents hold their streams open for ever, so waiting for them makes no sense.
	// They connect to another replica at once.
	g.Stop()
	sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), stopLimit)
	defer scancel()
	err = errors.Join(api.Shutdown(sctx), metrics.Shutdown(sctx))
	wg.Wait()
	if cause := context.Cause(ctx); !errors.Is(cause, context.Canceled) {
		err = errors.Join(cause, err)
	}
	return err
}
