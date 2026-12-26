// Package server implements the central server.
package server

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"kubeknock/internal/identity"
	"kubeknock/internal/store"
)

// Audience is what the tokens of agents and controllers must be issued for.
const Audience = "kubeknock-server"

// accessState is what the server needs to decide who may connect. It is replaced as a
// whole.
type accessState struct {
	clusters map[string]*identity.Cluster
	revoked  map[string]time.Time
}

// Access answers questions about clusters and certificates from memory.
type Access struct {
	st     *store.Store
	domain string
	cur    atomic.Pointer[accessState]
}

// NewAccess returns an Access that refuses everybody until the first Reload.
func NewAccess(st *store.Store, trustDomain string) *Access {
	a := &Access{st: st, domain: trustDomain}
	a.cur.Store(&accessState{})
	return a
}

// Reload reads the registered clusters and the revocations.
func (a *Access) Reload(ctx context.Context) error {
	list, err := a.st.Clusters(ctx)
	if err != nil {
		return err
	}
	n := &accessState{clusters: map[string]*identity.Cluster{}}
	if n.revoked, err = a.st.Revocations(ctx); err != nil {
		return err
	}
	for _, c := range list {
		k, err := identity.ParseKeys(c.JWKS)
		if err != nil {
			return fmt.Errorf("cluster %s: %w", c.Name, err)
		}
		n.clusters[c.Name] = &identity.Cluster{Name: c.Name, Issuer: c.Issuer, Keys: k, Audience: Audience,
			Agent: identity.ServiceAccount{Namespace: c.AgentNamespace, Name: c.AgentAccount}, Control: identity.ServiceAccount{Namespace: c.AgentNamespace, Name: c.ControllerAccount}}
	}
	a.cur.Store(n)
	return nil
}

// client is an authenticated connection.
type client struct {
	id      identity.ID
	issued  time.Time
	expires time.Time
}

var (
	errRevoked        = errors.New("this certificate was revoked")
	errUnknownCluster = errors.New("the cluster is not registered")
)

// check reports whether the client may still use the server. Streams call it again
// and again, because they outlive a single check.
func (a *Access) check(c *client, now time.Time) error {
	cur := a.cur.Load()
	if cur.clusters[c.id.Cluster] == nil {
		return fmt.Errorf("cluster %q is not registered", c.id.Cluster)
	}
	if t, ok := cur.revoked[c.id.String()]; ok && !c.issued.After(t) {
		return errRevoked
	}
	if now.After(c.expires) {
		return errors.New("the certificate has expired")
	}
	return nil
}

// authenticate returns the client behind a call, which must have one of the roles.
func (a *Access) authenticate(ctx context.Context, now time.Time, roles ...identity.Kind) (*client, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no connection")
	}
	t, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "TLS is required")
	}
	id, err := identity.FromTLS(&t.State, a.domain)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	leaf := t.State.VerifiedChains[0][0]
	c := &client{id, identity.IssuedAt(leaf), leaf.NotAfter}
	if err := a.check(c, now); err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	for _, r := range roles {
		if id.Kind == r {
			return c, nil
		}
	}
	return nil, status.Errorf(codes.PermissionDenied, "not allowed for the role %q", id.Kind)
}
