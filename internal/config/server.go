package config

import (
	"errors"
	"fmt"
	"os"

	"sigs.k8s.io/yaml"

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
	Metrics struct {
		Address string `json:"address"`
	} `json:"metrics"`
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
	if len(c.Agents.Names) == 0 {
		errs = append(errs, errors.New("agents.names needs at least one DNS name or address"))
	}
	if c.OIDC.Issuer == "" && c.BootstrapAdmin.TokenFile == "" {
		errs = append(errs, errors.New("nobody could log in: set oidc.issuer or bootstrapAdmin.tokenFile"))
	}
	if o := c.OIDC; o.Issuer != "" && (o.ClientID == "" || o.URL == "") {
		errs = append(errs, errors.New("oidc.clientID and oidc.url are required with oidc.issuer"))
	}
	if (c.API.CertFile == "") != (c.API.KeyFile == "") {
		errs = append(errs, errors.New("api.certFile and api.keyFile belong together"))
	}
	return c, errors.Join(errs...)
}
