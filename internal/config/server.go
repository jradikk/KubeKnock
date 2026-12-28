package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"kubeknock/internal/identity"
	"kubeknock/internal/product"
)

// Server is the configuration file of the server. Secrets are only named here and
// read from files, so the configuration itself can be shown to anybody.
type Server struct {
	APIVersion  string `json:"apiVersion"`
	Kind        string `json:"kind"`
	TrustDomain string `json:"trustDomain"`
	Database    struct {
		URLFile string `json:"urlFile"`
	} `json:"database"`
	CA struct {
		CertFile   string `json:"certFile"`
		KeyFile    string `json:"keyFile"`
		BundleFile string `json:"bundleFile"` // further roots, during a rotation
		// How long the certificates of agents and of the server are valid.
		CertificateLifetime metav1.Duration `json:"certificateLifetime"`
	} `json:"ca"`
	Agents struct {
		Address string   `json:"address"`
		Names   []string `json:"names"` // under which agents reach the server
	} `json:"agents"`
	API struct {
		Address string `json:"address"`
		// Without these two the API is plain HTTP, for use behind an ingress.
		CertFile string `json:"certFile"`
		KeyFile  string `json:"keyFile"`
	} `json:"api"`
	// UI is on by default. The API is the same without it.
	UI struct {
		Enabled bool `json:"enabled"`
	} `json:"ui"`
	// URL is where people reach the UI. Alerts link to it, and MCP needs it.
	URL string `json:"url"`
	// SecretKeyFile has the key for the secrets of alert destinations in the database.
	// Without it, nobody can add destinations.
	SecretKeyFile string `json:"secretKeyFile"`
	// MCP lets people connect AI applications, which then act for them.
	MCP struct {
		Enabled bool `json:"enabled"`
		// After this, the person has to connect the application again.
		LoginLifetime metav1.Duration `json:"loginLifetime"`
		// Read the descriptions that applications publish at a public address. Turn it
		// off if the server cannot reach the internet; applications then register here.
		ClientDocuments bool `json:"clientDocuments"`
	} `json:"mcp"`
	// LocalCluster is the cluster that the server runs in, which it then registers itself.
	// Without a name, every cluster is registered through the API.
	LocalCluster struct {
		Name                     string `json:"name"`
		AgentNamespace           string `json:"agentNamespace"`
		AgentServiceAccount      string `json:"agentServiceAccount"`
		ControllerServiceAccount string `json:"controllerServiceAccount"`
	} `json:"localCluster"`
	// BootstrapAdmin is optional once single sign-on works.
	BootstrapAdmin struct {
		TokenFile string `json:"tokenFile"`
	} `json:"bootstrapAdmin"`
	OIDC struct {
		Issuer           string   `json:"issuer"`
		ClientID         string   `json:"clientID"`
		ClientSecretFile string   `json:"clientSecretFile"` // empty for a public client
		CAFile           string   `json:"caFile"`
		Audiences        []string `json:"audiences"`
		Scopes           []string `json:"scopes"`
		UsernameClaim    string   `json:"usernameClaim"`
		GroupsClaim      string   `json:"groupsClaim"`
		URL              string   `json:"url"` // of the UI
	} `json:"oidc"`
	// Webhooks hear about new and resolved requests.
	Webhooks []Webhook `json:"webhooks"`
	Metrics  struct {
		Address string `json:"address"`
	} `json:"metrics"`
}

// Webhook is one receiver of events.
type Webhook struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	SecretFile string `json:"secretFile"` // at least 24 bytes, or whsec_ and base64
}

// LoadServer reads and checks a file. Unknown fields are errors.
func LoadServer(path string) (*Server, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := parseServer(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func parseServer(b []byte) (*Server, error) {
	c := &Server{}
	c.Agents.Address, c.API.Address, c.Metrics.Address = ":8443", ":8080", ":9465"
	c.UI.Enabled = true
	c.MCP.ClientDocuments, c.MCP.LoginLifetime.Duration = true, 7*24*time.Hour
	c.CA.CertificateLifetime.Duration = identity.LeafLifetime
	c.OIDC.Scopes, c.OIDC.UsernameClaim, c.OIDC.GroupsClaim = []string{"profile", "email"}, "preferred_username", "groups"
	if err := yaml.UnmarshalStrict(b, c); err != nil {
		return nil, err
	}
	var errs []error
	if c.APIVersion != product.APIVersion || c.Kind != "ServerConfig" {
		errs = append(errs, fmt.Errorf("expected apiVersion %s and kind ServerConfig", product.APIVersion))
	}
	for name, v := range map[string]string{"trustDomain": c.TrustDomain, "database.urlFile": c.Database.URLFile, "ca.certFile": c.CA.CertFile, "ca.keyFile": c.CA.KeyFile} {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	if d := c.CA.CertificateLifetime.Duration; d < time.Minute || d > identity.LeafLifetime {
		errs = append(errs, fmt.Errorf("ca.certificateLifetime must be between 1m and %s", identity.LeafLifetime))
	}
	if len(c.Agents.Names) == 0 {
		errs = append(errs, errors.New("agents.names needs at least one DNS name or address"))
	}
	if c.OIDC.Issuer == "" && c.BootstrapAdmin.TokenFile == "" {
		errs = append(errs, errors.New("nobody could log in: set oidc.issuer or bootstrapAdmin.tokenFile"))
	}
	if c.URL == "" {
		c.URL = c.OIDC.URL
	}
	c.URL = strings.TrimRight(c.URL, "/")
	if c.OIDC.URL == "" {
		c.OIDC.URL = c.URL
	}
	if o := c.OIDC; o.Issuer != "" && (o.ClientID == "" || o.URL == "") {
		errs = append(errs, errors.New("oidc.clientID and url are required with oidc.issuer"))
	}
	if u, err := url.Parse(c.URL); c.URL != "" && (err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.User != nil) {
		errs = append(errs, errors.New("url must be https://host, without a path"))
	}
	if d := c.MCP.LoginLifetime.Duration; c.MCP.Enabled && (c.URL == "" || !c.UI.Enabled || d < time.Hour || d > 30*24*time.Hour) {
		errs = append(errs, errors.New("mcp needs url, the UI for the login, and a loginLifetime between 1h and 720h"))
	}
	if l := c.LocalCluster; l.Name != "" {
		if l.AgentNamespace == "" || l.AgentServiceAccount == "" || l.ControllerServiceAccount == "" || l.AgentServiceAccount == l.ControllerServiceAccount {
			errs = append(errs, errors.New("localCluster needs agentNamespace, and different names in agentServiceAccount and controllerServiceAccount"))
		}
		if _, err := (identity.ID{TrustDomain: "x", Cluster: l.Name, Kind: identity.Controller}).URI(); err != nil {
			errs = append(errs, fmt.Errorf("localCluster.name: %w", err))
		}
	}
	names := map[string]bool{}
	for _, w := range c.Webhooks {
		u, err := url.Parse(w.URL)
		if w.Name == "" || names[w.Name] || w.SecretFile == "" || err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
			errs = append(errs, fmt.Errorf("webhook %q needs a name of its own, an http or https address and a secretFile", w.Name))
		}
		names[w.Name] = true
	}
	if (c.API.CertFile == "") != (c.API.KeyFile == "") {
		errs = append(errs, errors.New("api.certFile and api.keyFile belong together"))
	}
	return c, errors.Join(errs...)
}
