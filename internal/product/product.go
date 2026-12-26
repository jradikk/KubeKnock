// Package product is the only place that defines the product name and API group.
package product

import "strings"

// Name is set by the build: -ldflags "-X kubeknock/internal/product.Name=...".
var Name = "KubeKnock"

// Version is set by the build.
var Version = "dev"

const (
	// Group is a placeholder until the domain is registered.
	Group      = "kubeknock.io"
	APIVersion = Group + "/v1alpha1"
)

// Slug is the name in the form used for files, tables and sockets.
func Slug() string { return strings.ToLower(Name) }
