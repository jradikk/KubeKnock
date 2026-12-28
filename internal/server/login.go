package server

import (
	"encoding/json"
	"net/http"
	"time"

	"kubeknock/internal/access"
)

// tokenLogin is how long a browser stays logged in with a token that does not end.
const tokenLogin = 8 * time.Hour

// LoginRoutes adds what the UI needs to log in and out. bootstrap is nil if there is
// no bootstrap administrator.
func LoginRoutes(oidc bool, bootstrap *BootstrapAdmin) func(*http.ServeMux) {
	return func(m *http.ServeMux) {
		m.HandleFunc("GET /auth/methods", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]bool{"oidc": oidc, "token": bootstrap != nil})
		})
		m.HandleFunc("POST /auth/logout", func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(csrfHeader) == "" {
				http.Error(w, "missing header", http.StatusForbidden)
				return
			}
			http.SetCookie(w, cookie(sessionCookie, "", time.Time{}))
			w.WriteHeader(http.StatusNoContent)
		})
		if bootstrap == nil {
			return
		}
		m.HandleFunc("POST /auth/token", func(w http.ResponseWriter, r *http.Request) {
			// Without this check, another site could log somebody in as somebody else.
			if r.Header.Get(csrfHeader) == "" {
				http.Error(w, "missing header", http.StatusForbidden)
				return
			}
			var in struct{ Login, Token string }
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
				http.Error(w, "cannot read the token", http.StatusBadRequest)
				return
			}
			var p *access.Principal
			if in.Login == "" || in.Login == "admin" || in.Login == BootstrapName {
				p, _ = bootstrap.Authenticate(r.Context(), in.Token)
			}
			if p == nil {
				http.Error(w, "wrong token", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, cookie(sessionCookie, in.Token, time.Now().Add(tokenLogin)))
			w.WriteHeader(http.StatusNoContent)
		})
	}
}
