// Package access decides who may do what. Without a grant, nobody may do anything.
package access

import "fmt"

// Role includes all roles below it.
type Role int

const (
	None     Role = iota
	Viewer        // see rules, connections and requests
	Approver      // decide requests
	Editor        // create, change and delete rules
	Admin         // modes, clusters and access
)

var names = []string{"none", "viewer", "approver", "editor", "admin"}

func (r Role) String() string {
	if r < 0 || int(r) >= len(names) {
		return fmt.Sprintf("role %d", int(r))
	}
	return names[r]
}

// ParseRole reads the name of a role that can be granted.
func ParseRole(s string) (Role, error) {
	for i, n := range names[1:] {
		if n == s {
			return Role(i + 1), nil
		}
	}
	return None, fmt.Errorf("unknown role %q", s)
}

// Grant gives a role in a cluster and namespace. Empty means all of them.
type Grant struct {
	Role               Role
	Cluster, Namespace string
}

func (g Grant) covers(cluster, namespace string) bool {
	return (g.Cluster == "" || g.Cluster == cluster) && (g.Namespace == "" || g.Namespace == namespace)
}

// Principal is a person or program that uses the API.
type Principal struct {
	Name   string
	Grants []Grant
	// Groups are those that the identity provider named at the login.
	Groups []string
	// App is the application that acts for the person, if it is not the person.
	App string
}

// AtMost returns the same principal with no role above a limit.
func (p *Principal) AtMost(r Role) *Principal {
	out := *p
	out.Grants = make([]Grant, len(p.Grants))
	for i, g := range p.Grants {
		g.Role = min(g.Role, r)
		out.Grants[i] = g
	}
	return &out
}

// Can reports whether the principal has a role for one place. An empty cluster or
// namespace stands for something that applies to all of them, such as a rule for
// every namespace. That needs a grant for all of them.
func (p *Principal) Can(r Role, cluster, namespace string) bool {
	if p == nil || r <= None {
		return false
	}
	for _, g := range p.Grants {
		if g.Role >= r && g.covers(cluster, namespace) {
			return true
		}
	}
	return false
}

// Sees reports whether something may be shown. What applies to all namespaces also
// applies to those of the principal, so it is visible, although not changeable.
func (p *Principal) Sees(cluster, namespace string) bool {
	if p == nil {
		return false
	}
	for _, g := range p.Grants {
		if g.Role >= Viewer && (cluster == "" || g.Cluster == "" || g.Cluster == cluster) && (namespace == "" || g.Namespace == "" || g.Namespace == namespace) {
			return true
		}
	}
	return false
}
