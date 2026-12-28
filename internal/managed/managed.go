// Package managed reads the labels with which people choose what is protected, and how
// strictly. Both can be on a namespace and on a pod.
package managed

import (
	"kubeknock/internal/product"
	"kubeknock/internal/rules"
)

const (
	// Label switches the protection on with the value "true". Nothing else is touched.
	Label = product.Group + "/managed"
	// ModeLabel with the value "restrictive" blocks what no rule allows.
	ModeLabel = product.Group + "/mode"
)

// Wish is what the labels ask for.
type Wish struct{ Managed, Restrictive bool }

// Of combines the labels of a namespace and of a pod in it. The stricter one wins:
// whoever writes the manifest of a pod must not be able to take it out of a namespace
// that somebody else has put under protection.
func Of(namespace, pod map[string]string) (w Wish) {
	for _, l := range []map[string]string{namespace, pod} {
		w.Managed = w.Managed || l[Label] == "true"
		w.Restrictive = w.Restrictive || l[ModeLabel] == string(rules.Restrictive)
	}
	w.Restrictive = w.Restrictive && w.Managed
	return w
}
