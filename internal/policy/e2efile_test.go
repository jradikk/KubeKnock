package policy

import (
	"os"
	"testing"
)

// The rules of the end-to-end tests must stay valid; this finds a mistake without
// a cluster.
func TestEndToEndRules(t *testing.T) {
	f, err := os.Open("../../test/e2e/testdata/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if p, err := Parse(f); err != nil || len(p.Rules) != 20 || len(p.Modes) != 4 {
		t.Fatal(p, err)
	}
}
