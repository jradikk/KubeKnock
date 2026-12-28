//go:build e2e

package e2e

import (
	"strings"
	"testing"
	"time"
)

// labelled is a pod with labels, which connects to the outside as soon as it starts.
func labelled(ns, name, labels string) string {
	return strings.Replace(pod(ns, name), "spec:\n", "  labels: {"+labels+"}\nspec:\n", 1)
}

// rulesIn returns our tables in the network namespace of a pod.
func rulesIn(t *testing.T, ns, name string) string {
	t.Helper()
	return strings.TrimSpace(script(t, "node.sh", "rules-in", kubectl(t, "-n", ns, "get", "pod", name, "-o", "jsonpath={.status.podIP}")))
}

func connects(t *testing.T, pod string) bool {
	t.Helper()
	return dial(t, pod, "tcp4", join(ext1v4, 8080), "--timeout", "1s")[0].Kind == "ok"
}

// first returns whether the very first connection of a pod went through.
func first(t *testing.T, ns, name string) bool {
	t.Helper()
	var log string
	eventually(t, 15*time.Second, "the first connection of "+name, func() bool {
		log = kubectl(t, "-n", ns, "logs", name)
		return strings.Contains(log, "first ")
	})
	return strings.Contains(log, `"kind":"ok"`)
}

// TestManaged checks that nothing without a label is touched, and that the labels of
// namespaces and pods do what the README says.
func TestManaged(t *testing.T) {
	const on, strict = "kubeknock.io/managed=true", "kubeknock.io/mode=restrictive"
	namespace := func(t *testing.T, name string, pods ...string) {
		t.Helper()
		apply(t, "apiVersion: v1\nkind: Namespace\nmetadata: {name: "+name+"}\n---\n"+strings.Join(pods, "---\n"))
		t.Cleanup(func() { kubectl(t, "delete", "namespace", name, "--wait=true", "--timeout=60s") })
		kubectl(t, "-n", name, "wait", "pod", "--all", "--for=condition=Ready", "--timeout=60s")
	}
	untouched := func(t *testing.T, ns, name string) {
		t.Helper()
		if s := rulesIn(t, ns, name); s != "" {
			t.Errorf("rules in %s/%s: %s", ns, name, s)
		}
		if !connects(t, ns+"/"+name) {
			t.Errorf("%s/%s cannot connect", ns, name)
		}
	}

	// The rule file makes this namespace restrictive, which means nothing without the label.
	t.Run("Namespace", func(t *testing.T) {
		namespace(t, "later", pod("later", "app"))
		if !first(t, "later", "app") {
			t.Error("the first connection was blocked")
		}
		untouched(t, "later", "app")
		uid := kubectl(t, "-n", "later", "get", "pod", "app", "-o", "jsonpath={.metadata.uid}")
		evs, _ := agentLog(t)
		for _, e := range evs {
			if strings.Contains(e.raw, uid) {
				t.Error("the agent watched it: ", e.raw)
				break
			}
		}
		kubectl(t, "label", "namespace", "later", on)
		eventually(t, 10*time.Second, "enforced in the running pod", func() bool { return !connects(t, "later/app") })
		if rulesIn(t, "later", "app") == "" {
			t.Error("found no rules in a managed pod, so this test proves nothing")
		}
		apply(t, pod("later", "new"))
		kubectl(t, "-n", "later", "wait", "pod", "new", "--for=condition=Ready", "--timeout=60s")
		if first(t, "later", "new") {
			t.Error("the first connection of a new pod passed")
		}
		if _, msg := agentLog(t); strings.Contains(msg, `the pod started unprotected; it is protected from now on","pod":"later/`) {
			t.Error("the agent complains that the pod was not protected before anybody asked")
		}
		kubectl(t, "label", "namespace", "later", "kubeknock.io/managed-")
		eventually(t, 10*time.Second, "released", func() bool { return connects(t, "later/app") && connects(t, "later/new") })
		untouched(t, "later", "app")
	})

	// No setting names this namespace, so only the labels can make it strict.
	t.Run("Pod", func(t *testing.T) {
		namespace(t, "some", pod("some", "plain"), labelled("some", "watched", `kubeknock.io/managed: "true"`), labelled("some", "strict", `kubeknock.io/managed: "true", kubeknock.io/mode: restrictive`),
			labelled("some", "half", "kubeknock.io/mode: restrictive"))
		untouched(t, "some", "plain")
		untouched(t, "some", "half")
		if first(t, "some", "strict") || connects(t, "some/strict") {
			t.Error("the strict pod can connect")
		}
		if !connects(t, "some/watched") || rulesIn(t, "some", "watched") == "" {
			t.Error("the pod without a mode is not just watched")
		}
	})

	// The author of a pod must not get around what somebody set for the namespace.
	t.Run("PodCannotLeave", func(t *testing.T) {
		namespace(t, "whole", pod("whole", "app"))
		kubectl(t, "label", "namespace", "whole", on, strict)
		eventually(t, 10*time.Second, "enforced", func() bool { return !connects(t, "whole/app") })
		apply(t, labelled("whole", "sly", `kubeknock.io/managed: "false", kubeknock.io/mode: permissive`))
		kubectl(t, "-n", "whole", "wait", "pod", "sly", "--for=condition=Ready", "--timeout=60s")
		if first(t, "whole", "sly") || connects(t, "whole/sly") {
			t.Error("a pod got out with its own labels")
		}
		kubectl(t, "-n", "whole", "label", "pod", "app", "kubeknock.io/managed=false", "kubeknock.io/mode=permissive")
		time.Sleep(3 * time.Second)
		if connects(t, "whole/app") {
			t.Error("a running pod got out with its own labels")
		}
	})

	t.Run("WhileTheAgentIsAway", func(t *testing.T) {
		namespace(t, "gone", pod("gone", "app"))
		kubectl(t, "label", "namespace", "gone", on, strict)
		eventually(t, 10*time.Second, "enforced", func() bool { return !connects(t, "gone/app") })
		agentDown(t)
		kubectl(t, "label", "namespace", "gone", "kubeknock.io/managed-", "kubeknock.io/mode-")
		if connects(t, "gone/app") {
			t.Error("the rules did not stay without an agent")
		}
		agentUp(t)
		eventually(t, 20*time.Second, "the old rules are gone", func() bool { return connects(t, "gone/app") })
		untouched(t, "gone", "app")
	})
	stillEnforced(t)
}
