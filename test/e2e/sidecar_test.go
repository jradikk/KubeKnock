//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// These tests run last. They install everything again with the agents as sidecars,
// and run the same tests as for the DaemonSet, followed by those that only make
// sense for sidecars.

var (
	sidecars  bool // the helpers look into the pods instead of the DaemonSet
	sidecarNS = []string{"peers", "strict", "gated", "across"}
)

func TestSidecar(t *testing.T) {
	for _, s := range []struct {
		name string
		fn   func(*testing.T)
	}{
		{"Install", sidecarInstall}, {"Import", serverImport},
		{"PermissiveOnlyObserves", TestPermissiveOnlyObserves}, {"Rules", TestRules}, {"Hostnames", TestHostnames}, {"AcrossNodes", TestAcrossNodes},
		{"DeniedNeverArrives", TestDeniedNeverArrives}, {"Program", TestProgram}, {"ProbesNeedNoRules", TestProbesNeedNoRules}, {"FirstPacket", TestFirstPacket},
		{"MarksCannotForge", TestMarksCannotForge}, {"RawSocketsCannotSmuggle", TestRawSocketsCannotSmuggle}, {"RemovedRulesComeBack", TestRemovedRulesComeBack},
		{"PushAndHistory", serverPush}, {"EventsMatchTheSchema", eventsMatchTheSchema}, {"ReportsWhatIsWeak", sidecarReports}, {"Memory", sidecarMemory},
		{"RefusesTricks", sidecarTricks}, {"AdmissionPolicy", admissionPolicy}, {"SeesOnlyItsPod", sidecarSeesOnlyItsPod}, {"InjectorDown", injectorDown},
		{"Killed", sidecarKilled}, {"ServerDown", sidecarServerDown}, {"Revoke", sidecarRevoke},
		{"Hold", func(t *testing.T) {
			// As installed by default. Sidecars get their settings when they are made.
			helm(t, "defaults.onUnmatched=hold")
			rollout(t, "deploy/kubeknock-agent-controller")
			recreate(t)
			for _, s := range holdSteps {
				t.Run(s.name, s.fn)
			}
		}},
		{"NamespaceMode", sidecarNamespace}, {"Uninstall", sidecarUninstall},
	} {
		if !t.Run(s.name, s.fn) {
			t.Fatal("stopped: the next steps need this one")
		}
	}
}

// recreate makes all pods of the tests again, because a pod gets its sidecar only
// when it is created.
func recreate(t *testing.T) {
	t.Helper()
	for _, ns := range sidecarNS {
		kubectl(t, "-n", ns, "delete", "pod", "--all", "--wait=true")
	}
	b, err := os.ReadFile("testdata/workloads.yaml")
	if err != nil {
		t.Fatal(err)
	}
	apply(t, string(b))
	sidecarsReady(t)
}

func sidecarsReady(t *testing.T) {
	t.Helper()
	time.Sleep(time.Second) // a kill is not seen by the kubelet at once
	for _, ns := range sidecarNS {
		if kubectl(t, "-n", ns, "get", "pod", "-o", "name") != "" {
			kubectl(t, "-n", ns, "wait", "pod", "--all", "--for=condition=Ready", "--timeout=110s")
		}
	}
}

func sidecarInstall(t *testing.T) {
	// Start with an empty database: the tests before have left rules in it.
	cleanSlate(t)
	script(t, "deploy.sh", profile, "sidecar")
	rollout(t, "deploy/kubeknock-agent-controller")
	if s := kubectl(t, "get", "daemonset", "-A", "-l", "app.kubernetes.io/instance="+agentDS, "-o", "name"); s != "" {
		t.Error("the DaemonSet is still there: ", s)
	}
	helm(t, "defaults.onUnmatched=deny")
	rollout(t, "deploy/kubeknock-agent-controller")
	sidecars = true
	recreate(t)
	for _, ns := range []string{"peers", "strict", "gated"} {
		for _, l := range strings.Split(kubectl(t, "-n", ns, "get", "pod", "-o", `jsonpath={range .items[*]}{.metadata.name} {.spec.initContainers[0].name}{"\n"}{end}`), "\n") {
			if f := strings.Fields(l); len(f) != 2 || f[1] != agentDS {
				t.Errorf("no sidecar in %s: %q", ns, l)
			}
		}
	}
	if s := kubectl(t, "-n", "kube-system", "get", "pod", "-o", "jsonpath={.items[*].spec.initContainers[*].name}"); strings.Contains(s, agentDS) {
		t.Error("a sidecar in kube-system")
	}
}

func sidecarReports(t *testing.T) {
	type workload struct {
		Namespace, AgentMode, Unenforceable string
		Workload                            struct{ Name string }
	}
	eventually(t, 30*time.Second, "the workloads and what is weak about them", func() bool {
		b, _ := json.Marshal(api(t, "GET", "clusters/"+cluster+"/workloads", nil)["workloads"])
		var l []workload
		if err := json.Unmarshal(b, &l); err != nil {
			t.Fatal(err)
		}
		good := 0
		for _, w := range l {
			switch w.Namespace + "/" + w.Workload.Name {
			case "strict/attacker":
				if strings.Contains(w.Unenforceable, "NET_ADMIN") {
					good++
				}
			case "strict/c-none":
				if w.AgentMode == "sidecar" && w.Unenforceable == "" {
					good++
				}
			case "kube-system/coredns":
				if w.AgentMode != "sidecar" {
					good++
				}
			}
		}
		return good == 3
	})
}

// sidecarMemory checks the limit of the specification for every sidecar.
func sidecarMemory(t *testing.T) {
	out, err := run(10*time.Second, "", "ps", "-C", "sidecar", "-o", "rss=")
	if err != nil {
		t.Fatal(err)
	}
	n, most := 0, 0
	for _, f := range strings.Fields(out) {
		var kb int
		fmt.Sscan(f, &kb)
		n, most = n+1, max(most, kb)
	}
	t.Logf("%d sidecars, the largest uses %.1f MB", n, float64(most)/1024)
	if n < 10 || most > 30<<10 {
		t.Error("a sidecar must stay below 30 MB")
	}
}

func refused(t *testing.T, what, want, stdin string, args ...string) {
	t.Helper()
	out, err := run(30*time.Second, stdin, "kubectl", args...)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %s %v", what, out, err)
	}
}

func withSpec(ns, name, spec string) string {
	return strings.Replace(pod(ns, name), "spec:\n", "spec:\n"+spec, 1)
}

func sidecarTricks(t *testing.T) {
	refused(t, "another image for the agent", "cannot be changed", "", "-n", "strict", "patch", "pod", "c-none", "-p",
		`{"spec":{"initContainers":[{"name":"kubeknock-agent","image":"kubeknock-tool:dev"}]}}`)
	mount := `[{"name":"kubeknock-token","mountPath":"/token"}]`
	refused(t, "a debug container with the token", "must not mount", "", "-n", "strict", "patch", "pod", "c-none", "--subresource=ephemeralcontainers", "-p",
		`{"spec":{"ephemeralContainers":[{"name":"debug","image":"kubeknock-tool:dev","imagePullPolicy":"Never","volumeMounts":`+mount+`}]}}`)
	refused(t, "a pod with the token", "must not mount", withSpec("strict", "thief", `  initContainers:
    - name: first
      image: kubeknock-tool:dev
      volumeMounts: `+mount+"\n"), "apply", "-f", "-")

	// Whoever brings an agent of their own gets ours.
	apply(t, withSpec("strict", "forger", `  initContainers:
    - name: kubeknock-agent
      image: kubeknock-tool:dev
      imagePullPolicy: Never
      restartPolicy: Always
      args: ["serve"]
`))
	defer kubectl(t, "-n", "strict", "delete", "pod", "forger", "--wait=false")
	kubectl(t, "-n", "strict", "wait", "pod", "forger", "--for=condition=Ready", "--timeout=60s")
	if s := kubectl(t, "-n", "strict", "get", "pod", "forger", "-o", "jsonpath={.spec.initContainers[*].image}"); strings.Contains(s, "tool") || strings.Contains(s, " ") {
		t.Error("the forged agent stayed: ", s)
	}
	expect(t, "strict/forger", "tcp4", join(ext1v4, 8080), closed)
}

// sidecarSeesOnlyItsPod enrols from the application, with a token that every pod can
// have, and asks for rules.
func sidecarSeesOnlyItsPod(t *testing.T) {
	ca := kubectl(t, "-n", agentNS, "get", "configmap", "kubeknock-agent-server-ca", "-o", "jsonpath={.data.ca\\.crt}")
	cm, err := run(time.Minute, "", "kubectl", "-n", "peers", "create", "configmap", "curious", "--from-literal=ca.crt="+ca, "--dry-run=client", "-o", "yaml")
	if err != nil {
		t.Fatal(err)
	}
	apply(t, cm+"---\n"+strings.Replace(withSpec("peers", "curious", `  volumes:
    - name: ca
      configMap:
        name: curious
    - name: own
      projected:
        sources:
          - serviceAccountToken:
              audience: kubeknock-server
              expirationSeconds: 600
              path: token
`), "      args:", `      volumeMounts:
        - name: ca
          mountPath: /ca
        - name: own
          mountPath: /token
      args:`, 1))
	defer kubectl(t, "-n", "peers", "delete", "pod/curious", "configmap/curious", "--wait=false")
	kubectl(t, "-n", "peers", "wait", "pod", "curious", "--for=condition=Ready", "--timeout=60s")
	ask := func(role string) string {
		return tool(t, "peers/curious", "enroll", "--server", "kubeknock-server-agents.kubeknock.svc:8443", "--ca-file", "/ca/ca.crt", "--token-file", "/token/token", "--cluster", cluster, "--role", role, "--sync", "3s")
	}
	if out := ask("ROLE_NODE_AGENT"); !strings.Contains(out, `"enrolled":false`) {
		t.Errorf("became an agent of the node: %s", out)
	}
	var got struct {
		Enrolled bool
		Rules    []string
		Self     string
		Peers    int
	}
	out := ask("ROLE_SIDECAR")
	if err := json.Unmarshal([]byte(out), &got); err != nil || !got.Enrolled || got.Self != "curious" || len(got.Rules) != 0 || got.Peers != 0 {
		t.Errorf("a pod without rules sees %s", out)
	}
}

// injectorDown shows that no pod slips through, and that nothing else is blocked.
func injectorDown(t *testing.T) {
	scale(t, agentNS, "deploy/kubeknock-agent-controller", 0)
	kubectl(t, "-n", agentNS, "wait", "pod", "-l", "app.kubernetes.io/name=kubeknock-agent-controller", "--for=delete", "--timeout=60s")
	apply(t, "apiVersion: v1\nkind: Namespace\nmetadata: {name: alone}\n---\n"+pod("alone", "plain")) // nobody asked to manage it
	defer kubectl(t, "delete", "namespace", "alone", "--wait=false")
	kubectl(t, "-n", "alone", "wait", "pod", "plain", "--for=condition=Ready", "--timeout=60s")
	expect(t, "alone/plain", "tcp4", join(ext1v4, 8080), open)
	if s := kubectl(t, "-n", "alone", "get", "pod", "plain", "-o", "jsonpath={.spec.initContainers[*].name}"); s != "" {
		t.Error("a sidecar in a pod without the label: ", s)
	}
	refused(t, "a labelled pod without the injector", "failed calling webhook", labelled("alone", "asked", `kubeknock.io/managed: "true"`), "apply", "-f", "-")
	refused(t, "a pod without the injector", "failed calling webhook", pod("strict", "slips"), "apply", "-f", "-")
	kubectl(t, "-n", "kube-system", "delete", "pod", "-l", "k8s-app=kube-dns")
	kubectl(t, "-n", "kube-system", "wait", "pod", "-l", "k8s-app=kube-dns", "--for=condition=Ready", "--timeout=90s")
	stillEnforced(t)
	scale(t, agentNS, "deploy/kubeknock-agent-controller", 1)
	eventually(t, 30*time.Second, "pods can be created again", func() bool {
		_, err := run(20*time.Second, pod("strict", "slips"), "kubectl", "apply", "-f", "-")
		return err == nil
	})
	apply(t, labelled("alone", "asked", `kubeknock.io/managed: "true", kubeknock.io/mode: restrictive`))
	kubectl(t, "-n", "alone", "wait", "pod", "asked", "--for=condition=Ready", "--timeout=60s")
	if s := kubectl(t, "-n", "alone", "get", "pod", "asked", "-o", "jsonpath={.spec.initContainers[*].name}"); s != agentDS {
		t.Errorf("sidecars in a pod with the label: %q", s)
	}
	expect(t, "alone/asked", "tcp4", join(ext1v4, 8080), closed) // no setting says so, only the label
	defer kubectl(t, "-n", "strict", "delete", "pod", "slips", "--wait=false")
	kubectl(t, "-n", "strict", "wait", "pod", "slips", "--for=condition=Ready", "--timeout=60s")
	expect(t, "strict/slips", "tcp4", join(ext1v4, 8080), closed)
}

func sidecarKilled(t *testing.T) {
	check := streams(t)
	script(t, "node.sh", "kill-agent")
	if r := dial(t, "strict/c-none", "tcp4", join(ext1v4, 8080), "--timeout", "1s")[0]; r.Kind == "ok" {
		t.Error("a new connection passed while the agent was dead")
	}
	ready(t)
	stillEnforced(t)
	// The peers and Services behind the rules are known again as well.
	expect(t, "strict/c-service", "tcp4", join(clusterIP(t, "peers", "web", false), 80), open)
	expect(t, "strict/c-workload", "tcp4", join(addr(t, "peers", "app=web", false), 8080), open)
	expect(t, "strict/c-namespace", "tcp4", join(addr(t, "peers", "app=web", false), 8080), open)
	check()
}

// sidecarServerDown restarts the sidecars while the server is away.
func sidecarServerDown(t *testing.T) {
	scale(t, agentNS, serverDeploy, 0)
	time.Sleep(3 * time.Second)
	stillEnforced(t)
	restartAgents(t)
	ready(t)
	stillEnforced(t)
	expect(t, "strict/c-service", "tcp4", join(clusterIP(t, "peers", "web", false), 80), open)
	// A new pod starts, with the default mode of the cluster.
	apply(t, pod("strict", "early"))
	defer kubectl(t, "-n", "strict", "delete", "pod", "early", "--wait=false")
	kubectl(t, "-n", "strict", "wait", "pod", "early", "--for=condition=Ready", "--timeout=60s")
	expect(t, "strict/early", "tcp4", join(ext1v4, 8080), open)
	scale(t, agentNS, serverDeploy, 1)
	eventually(t, time.Minute, "the new pod has its rules", func() bool { return dial(t, "strict/early", "tcp4", join(ext1v4, 8080))[0].Kind != "ok" })
	eventually(t, time.Minute, "changes arrive again", func() bool {
		_, msg := agentLog(t)
		return strings.Contains(msg, `"connected":true`)
	})
	serverPush2(t, "after-outage")
}

func sidecarRevoke(t *testing.T) {
	uid := kubectl(t, "-n", "strict", "get", "pod", "c-none", "-o", "jsonpath={.metadata.uid}")
	id := ""
	for _, a := range api(t, "GET", "clusters/"+cluster+"/agents", nil)["agents"].([]any) {
		if s, _ := a.(map[string]any)["identity"].(string); strings.HasSuffix(s, "/pod/"+uid+"/sidecar") {
			id = s
		}
	}
	if id == "" {
		t.Fatal("the sidecar is not in the list of agents")
	}
	time.Sleep(1100 * time.Millisecond)
	api(t, "POST", "clusters/"+cluster+"/revoke", map[string]any{"identity": id, "comment": "e2e"})
	time.Sleep(2 * time.Second)
	stillEnforced(t)
	serverPush2(t, "after-revoke") // it has a new certificate
}

// sidecarNamespace lets the DaemonSet protect everything but one namespace.
func sidecarNamespace(t *testing.T) {
	helm(t, "agentMode.default=daemonset", "agentMode.namespaces.strict=sidecar", "defaults.onUnmatched=deny")
	rollout(t, "deploy/kubeknock-agent-controller")
	rollout(t, "daemonset/"+agentDS)
	recreate(t) // the pods of "strict" too, because their sidecars still have the old settings
	if s := kubectl(t, "-n", "gated", "get", "pod", "-o", "jsonpath={.items[*].spec.initContainers[*].name}"); s != "" {
		t.Error("a sidecar in a namespace of the DaemonSet: ", s)
	}
	eventually(t, 30*time.Second, "both agents work together", func() bool {
		return dial(t, "strict/c-to-gated", "tcp4", join(addr(t, "gated", "app=server", false), 8080))[0].Kind == "ok"
	})
	gated := addr(t, "gated", "app=server", false)
	expect(t, "strict/c-to-gated", "tcp4", join(gated, 9090), closed)
	expect(t, "strict/c-not-to-gated", "tcp4", join(gated, 8080), closed)
	expect(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080), open)
	expect(t, "strict/c-none", "tcp4", join(ext1v4, 8080), closed)
	sidecars = false
	evs, _ := agentLog(t)
	for _, e := range evs {
		if strings.Contains(e.raw, `"uid":"`+kubectl(t, "-n", "strict", "get", "pod", "c-none", "-o", "jsonpath={.metadata.uid}")+`"`) && e.ActionID == 2 {
			t.Error("the agent of the node handled a pod that has a sidecar: ", e.raw)
			break
		}
	}
}

func sidecarUninstall(t *testing.T) {
	kubectl(t, "-n", "strict", "delete", "pod", "--all") // a sidecar goes only with its pod
	serverUninstall(t)
	recreate(t)
	if s := kubectl(t, "get", "pod", "-A", "-o", "jsonpath={.items[*].spec.initContainers[*].name}"); strings.Contains(s, agentDS) {
		t.Error("sidecars after the uninstall")
	}
	if out := script(t, "node.sh", "leftovers"); strings.TrimSpace(out) != "" {
		t.Errorf("left behind:\n%s", out)
	}
}

// admissionPolicy applies the example from the documentation.
func admissionPolicy(t *testing.T) {
	const file = "/examples/admission/policy.yaml"
	kubectl(t, "apply", "-f", root+file)
	defer func() {
		kubectl(t, "delete", "-f", root+file)
		kubectl(t, "label", "namespace", "strict", "connections-")
	}()
	kubectl(t, "label", "namespace", "strict", "connections=enforced", "--overwrite")
	pod := func(name, spec, context string) string {
		return fmt.Sprintf("apiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: strict}\nspec:\n  %s\n  terminationGracePeriodSeconds: 0\n  containers:\n    - {name: tool, image: \"kubeknock-tool:dev\", imagePullPolicy: Never, args: [serve], securityContext: %s}\n", name, spec, context)
	}
	bad := map[string]string{
		"network of the node":         pod("bad-network", "hostNetwork: true", "{}"),
		"privileged container":        pod("bad-privileged", "restartPolicy: Always", "{privileged: true}"),
		"with NET_ADMIN or SYS_ADMIN": pod("bad-capability", "restartPolicy: Always", "{capabilities: {add: [NET_ADMIN]}}"),
	}
	for want, yaml := range bad {
		eventually(t, 30*time.Second, "refused: "+want, func() bool { // the policy needs a moment to take effect
			_, err := run(20*time.Second, yaml, "kubectl", "create", "--dry-run=server", "-f", "-")
			return err != nil && strings.Contains(err.Error(), want)
		})
	}
	apply(t, pod("good", "restartPolicy: Always", "{capabilities: {drop: [ALL]}}")) // and the sidecar is accepted
	defer kubectl(t, "-n", "strict", "delete", "pod", "good", "--wait=false")
	kubectl(t, "-n", "strict", "wait", "pod", "good", "--for=condition=Ready", "--timeout=60s")
	if s := kubectl(t, "-n", "strict", "get", "pod", "good", "-o", "jsonpath={.spec.initContainers[*].name}"); s != agentDS {
		t.Errorf("sidecars: %q", s)
	}
	if _, err := run(30*time.Second, "", "kubectl", "-n", "strict", "debug", "good", "--image=kubeknock-tool:dev", "--profile=netadmin", "--", "/tool", "serve"); err == nil {
		t.Error("a debug container with NET_ADMIN was accepted")
	}
}
