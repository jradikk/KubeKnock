package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"

	"kubeknock/api"
	"kubeknock/internal/access"
	apiv1 "kubeknock/internal/gen/api/v1"
)

const maxBody = 8 << 20

// requestLimit is for a whole request to the API or for readiness, with the time it waits for one of the
// few connections to the database.
const requestLimit = 15 * time.Second

// errNoGrants means that the token is good, but the roles of its owner cannot be read.
var errNoGrants = errors.New("cannot read the roles")

type principalKey struct{}

func principalFrom(ctx context.Context) *access.Principal {
	p, _ := ctx.Value(principalKey{}).(*access.Principal)
	return p
}

// Authenticator finds out who sent a request.
type Authenticator interface {
	// Authenticate returns an error if the token is not valid.
	Authenticate(ctx context.Context, token string) (*access.Principal, error)
}

// BootstrapName is the bootstrap admin in the audit log. Nobody else can use it.
const BootstrapName = "bootstrap-admin"

// BootstrapAdmin accepts one fixed token, for the time before single sign-on works.
type BootstrapAdmin struct{ hash [32]byte }

// NewBootstrapAdmin returns an error for a token that could be guessed.
func NewBootstrapAdmin(token string) (*BootstrapAdmin, error) {
	if len(token) < 32 {
		return nil, errors.New("the token of the bootstrap admin must have at least 32 characters")
	}
	return &BootstrapAdmin{sha256.Sum256([]byte(token))}, nil
}

// Authenticate implements Authenticator.
func (b *BootstrapAdmin) Authenticate(_ context.Context, token string) (*access.Principal, error) {
	h := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(h[:], b.hash[:]) != 1 {
		return nil, errors.New("unknown token")
	}
	return &access.Principal{Name: BootstrapName, Grants: []access.Grant{{Role: access.Admin}}}, nil
}

// mark tells whether something was made with this token, without the token.
func (b *BootstrapAdmin) mark() []byte {
	if b == nil {
		return nil
	}
	return hashToken("bootstrap " + string(b.hash[:]))
}

// NewHandler serves the public API. Every path below /api/ needs a login, except
// the OpenAPI document. ready reports whether the server can work.
func NewHandler(ctx context.Context, a *API, auth Authenticator, ready func(context.Context) error, more ...func(*http.ServeMux)) (http.Handler, error) {
	gw := runtime.NewServeMux()
	if err := errors.Join(apiv1.RegisterRuleServiceHandlerServer(ctx, gw, a), apiv1.RegisterClusterServiceHandlerServer(ctx, gw, a), apiv1.RegisterAuditServiceHandlerServer(ctx, gw, a), apiv1.RegisterApprovalServiceHandlerServer(ctx, gw, a), apiv1.RegisterAccessServiceHandlerServer(ctx, gw, a), apiv1.RegisterStatsServiceHandlerServer(ctx, gw, a), apiv1.RegisterAlertServiceHandlerServer(ctx, gw, a)); err != nil {
		return nil, err
	}
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	m.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestLimit)
		defer cancel()
		if err := ready(ctx); err != nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
		}
	})
	m.HandleFunc("GET /api/openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(api.OpenAPI)
	})
	m.Handle("/api/", login(auth, gw))
	for _, add := range more {
		add(m)
	}
	return headers(m), nil
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func login(auth Authenticator, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestLimit)
		defer cancel()
		t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if c, err := r.Cookie(sessionCookie); !ok && err == nil {
			// The browser adds the cookie by itself, also to requests that another site
			// caused. Those can neither set this header nor read the answer.
			if r.Method != http.MethodGet && r.Header.Get(csrfHeader) == "" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"code":7,"message":"the header ` + csrfHeader + ` is missing"}`))
				return
			}
			t, ok = c.Value, true
		}
		var p *access.Principal
		if ok {
			var err error
			if p, err = auth.Authenticate(ctx, t); errors.Is(err, errNoGrants) {
				// Not "not logged in", because then the UI would log the user out.
				slog.Error("login", "error", err)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"code":14,"message":"the database does not answer"}`))
				return
			}
		}
		if p == nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":16,"message":"not logged in"}`))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, principalKey{}, p)))
	})
}
