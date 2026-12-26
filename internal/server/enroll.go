package server

import (
	"context"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "kubeknock/internal/gen/agent/v1"
	"kubeknock/internal/identity"
)

// Enrollment exchanges ServiceAccount tokens for certificates.
type Enrollment struct {
	agentv1.UnimplementedEnrollmentServiceServer
	Access *Access
	CA     *identity.CA
	Now    func() time.Time
}

var roles = map[agentv1.Role]identity.Kind{agentv1.Role_ROLE_NODE_AGENT: identity.NodeAgent, agentv1.Role_ROLE_SIDECAR: identity.Sidecar, agentv1.Role_ROLE_CONTROLLER: identity.Controller}

// Enroll implements the service.
func (e *Enrollment) Enroll(_ context.Context, r *agentv1.EnrollRequest) (*agentv1.EnrollResponse, error) {
	// The caller learns only that it was refused. The reason is for our own log.
	refused := func(err error) error {
		slog.Warn("enrolment refused", "cluster", r.GetCluster(), "role", r.GetRole().String(), "error", err)
		return status.Error(codes.PermissionDenied, "enrolment refused; the log of the server has the reason")
	}
	c := e.Access.cur.Load().clusters[r.GetCluster()]
	if c == nil {
		return nil, refused(errUnknownCluster)
	}
	v, err := c.Verify(r.GetToken(), roles[r.GetRole()], e.Now())
	if err != nil {
		return nil, refused(err)
	}
	chain, until, err := e.CA.SignClient(r.GetSigningRequest(), v.ID)
	if err != nil {
		return nil, refused(err)
	}
	slog.Info("enrolled", "cluster", v.ID.Cluster, "role", string(v.ID.Kind), "node", v.ID.Node, "until", until)
	return &agentv1.EnrollResponse{Chain: chain, Roots: e.CA.Bundle()}, nil
}
