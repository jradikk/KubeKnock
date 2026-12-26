package identity

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	maxToken  = 16 << 10
	tokenSkew = 30 * time.Second
)

// tokenAlgorithms are those that Kubernetes signs with. A list is needed so that a
// token cannot choose "none" or a symmetric algorithm.
var tokenAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.ES384, jose.ES512}

// ServiceAccount names an account in a cluster.
type ServiceAccount struct{ Namespace, Name string }

// Cluster is what an administrator registered for a cluster. It is enough to check
// the cluster's tokens without any connection to it.
type Cluster struct {
	Name     string
	Issuer   string
	Keys     jose.JSONWebKeySet
	Audience string
	Agent    ServiceAccount // of the node agents
	Control  ServiceAccount // of the controller
}

// ParseKeys reads a JWKS document, as served by the cluster at /openid/v1/jwks.
func ParseKeys(b []byte) (s jose.JSONWebKeySet, err error) {
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("public keys: %w", err)
	}
	if len(s.Keys) == 0 {
		return s, errors.New("public keys: the document contains none")
	}
	for i := range s.Keys {
		if k := &s.Keys[i]; !k.Valid() || !k.IsPublic() {
			return s, fmt.Errorf("public keys: key %q is not a valid public key", k.KeyID)
		}
	}
	return s, nil
}

// kubeClaims is the private part of a projected ServiceAccount token.
type kubeClaims struct {
	Kubernetes struct {
		Namespace      string  `json:"namespace"`
		ServiceAccount objName `json:"serviceaccount"`
		Pod            objName `json:"pod"`
		Node           objName `json:"node"`
	} `json:"kubernetes.io"`
}
type objName struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// Verified is the result of checking a token.
type Verified struct {
	ID      ID
	Hash    [32]byte // of the token, to recognise it when it is used again
	Expires time.Time
}

// Verify checks a token for the wanted role and returns the identity that it proves.
// The caller asks for a role, but the token alone decides about cluster, node and
// pod.
func (c *Cluster) Verify(raw string, want Kind, now time.Time) (*Verified, error) {
	if len(raw) > maxToken {
		return nil, errors.New("token too long")
	}
	t, err := jwt.ParseSigned(raw, tokenAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("token: %w", err)
	}
	var std jwt.Claims
	var k kubeClaims
	if err := t.Claims(&c.Keys, &std, &k); err != nil {
		return nil, fmt.Errorf("token signature: %w", err)
	}
	if std.Expiry == nil {
		return nil, errors.New("the token never expires; only projected tokens are accepted")
	}
	if !slices.Contains(std.Audience, c.Audience) || len(std.Audience) != 1 {
		return nil, fmt.Errorf("the token must be for the audience %q only", c.Audience)
	}
	if err := std.ValidateWithLeeway(jwt.Expected{Issuer: c.Issuer, Time: now}, tokenSkew); err != nil {
		return nil, fmt.Errorf("token: %w", err)
	}
	kc := &k.Kubernetes
	if kc.Pod.UID == "" {
		return nil, errors.New("the token is not bound to a pod")
	}
	sa := ServiceAccount{kc.Namespace, kc.ServiceAccount.Name}
	id := ID{Cluster: c.Name, Kind: want}
	switch want {
	case NodeAgent:
		if sa != c.Agent {
			return nil, fmt.Errorf("%s/%s is not the ServiceAccount of the agents", sa.Namespace, sa.Name)
		}
		if id.Node = kc.Node.Name; id.Node == "" {
			return nil, errors.New("the token does not name its node; Kubernetes 1.30 or later is needed")
		}
	case Controller:
		if sa != c.Control {
			return nil, fmt.Errorf("%s/%s is not the ServiceAccount of the controller", sa.Namespace, sa.Name)
		}
	case Sidecar:
		id.Namespace, id.PodUID = kc.Namespace, kc.Pod.UID
	default:
		return nil, fmt.Errorf("unknown role %q", want)
	}
	return &Verified{ID: id, Hash: sha256.Sum256([]byte(raw)), Expires: std.Expiry.Time()}, nil
}
