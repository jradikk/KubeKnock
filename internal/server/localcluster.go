package server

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
	"os"
	"path/filepath"
	"reflect"
	"time"

	"kubeknock/internal/identity"
	"kubeknock/internal/product"
	"kubeknock/internal/store"
)

const (
	serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"
	localRefresh      = 10 * time.Minute // clusters replace their keys now and then
	localRetry        = 5 * time.Second
	localTimeout      = 10 * time.Second
	maxDiscovery      = 1 << 20
)

// LocalCluster registers the cluster that the server itself runs in, so that nobody has
// to do it by hand. It reads the public keys of the cluster, which every ServiceAccount
// may do, and nothing else.
type LocalCluster struct {
	Store   *store.Store
	Cluster store.Cluster // without issuer and keys
	URL     string        // of the Kubernetes API
	Token   string        // file; it is read each time, because the kubelet renews it
	Client  *http.Client
}

// NewLocalCluster finds the Kubernetes API in the way that every pod does.
func NewLocalCluster(st *store.Store, c store.Cluster) (*LocalCluster, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("localCluster works only inside a cluster")
	}
	pem, err := os.ReadFile(filepath.Join(serviceAccountDir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the ServiceAccount has no root certificate")
	}
	return &LocalCluster{Store: st, Cluster: c, URL: "https://" + net.JoinHostPort(host, port), Token: filepath.Join(serviceAccountDir, "token"),
		Client: &http.Client{Timeout: localTimeout, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}, nil
}

// Run registers the cluster and keeps its keys current until ctx ends.
func (l *LocalCluster) Run(ctx context.Context) {
	for {
		wait := localRefresh
		if err := l.Sync(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("cannot register the cluster of this server; trying again", "cluster", l.Cluster.Name, "error", err)
			wait = localRetry
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Sync registers the cluster, if something about it has changed.
func (l *LocalCluster) Sync(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*localTimeout)
	defer cancel()
	var d struct {
		Issuer string `json:"issuer"`
	}
	b, err := l.get(ctx, "/.well-known/openid-configuration")
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &d); err != nil || d.Issuer == "" {
		return errors.Join(errors.New("the cluster does not name the issuer of its tokens"), err)
	}
	c := l.Cluster
	c.Issuer = d.Issuer
	// Not the address in the document, which can be one that only others reach.
	if c.JWKS, err = l.get(ctx, "/openid/v1/jwks"); err != nil {
		return err
	}
	if _, err := identity.ParseKeys(c.JWKS); err != nil {
		return err
	}
	all, err := l.Store.Clusters(ctx)
	if err != nil {
		return err
	}
	for _, old := range all {
		if old.Name == c.Name && same(old, c) {
			return nil
		}
	}
	if err := l.Store.PutCluster(ctx, store.Actor{Name: product.Slug(), Source: "server", Reason: "the cluster of this server"}, &c); err != nil {
		return err
	}
	slog.Info("registered the cluster of this server", "cluster", c.Name, "issuer", c.Issuer)
	return nil
}

func same(a, b store.Cluster) bool {
	var x, y any
	if json.Unmarshal(a.JWKS, &x) != nil || json.Unmarshal(b.JWKS, &y) != nil || !reflect.DeepEqual(x, y) {
		return false
	}
	a.JWKS, b.JWKS = nil, nil
	return reflect.DeepEqual(a, b)
}

func (l *LocalCluster) get(ctx context.Context, path string) ([]byte, error) {
	token, err := os.ReadFile(l.Token)
	if err != nil {
		return nil, err
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, l.URL+path, nil)
	if err != nil {
		return nil, err
	}
	q.Header.Set("Authorization", "Bearer "+string(bytes.TrimSpace(token)))
	r, err := l.Client.Do(q)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(r.Body, maxDiscovery))
	if err == nil && r.StatusCode != http.StatusOK {
		err = fmt.Errorf("%s: %s", path, r.Status)
	}
	return b, err
}
