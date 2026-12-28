//go:build e2e

package e2e

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// These steps of TestServer cover what happens to a running installation: a silent
// network, short certificates, a restart of the controller, and a log collector.

func isConnected(t *testing.T, want string) func() bool {
	return func() bool { return metric(t, "kubeknock_agent_server_connected") == want }
}

// networkCut drops every packet between the agents and the server, without a word to
// either. The rule for that is inside the server's pod.
func networkCut(t *testing.T) {
	ip := kubectl(t, "-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=kubeknock-server", "-o", "jsonpath={.items[0].status.podIP}")
	check := streams(t)
	script(t, "node.sh", "cut", ip, "8443")
	joined := false
	defer func() {
		if !joined {
			script(t, "node.sh", "uncut", ip)
		}
	}()
	start := time.Now()
	eventually(t, 80*time.Second, "the agents notice", isConnected(t, "0"))
	t.Logf("noticed after %s", time.Since(start).Round(time.Second))
	stillEnforced(t)
	script(t, "node.sh", "uncut", ip)
	joined = true
	eventually(t, 80*time.Second, "connected again", isConnected(t, "1"))
	serverPush2(t, "after-cut")
	check()
}

// certificates makes them valid for a minute, and watches renewals and an outage that
// is longer than their life.
func certificates(t *testing.T) {
	server := func(set string) {
		t.Helper()
		if _, err := run(3*time.Minute, "", "helm", "upgrade", "kubeknock-server", root+"/charts/kubeknock/charts/server", "-n", agentNS, "--reuse-values", "--set", set, "--wait"); err != nil {
			t.Fatal(err)
		}
		// The old server serves for some seconds more, and an agent that reaches it gets a
		// certificate with the old lifetime.
		eventually(t, time.Minute, "the old server is gone", func() bool {
			return len(strings.Fields(kubectl(t, "-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=kubeknock-server", "-o", "name"))) == 1
		})
	}
	server("ca.certificateLifetime=1m")
	defer func() {
		server("ca.certificateLifetime=24h")
		kubectl(t, "-n", agentNS, "rollout", "restart", "ds/"+agentDS) // not to wait for the next renewal
		ready(t)
		eventually(t, time.Minute, "certificates for a day", func() bool { return isConnected(t, "1")() && time.Until(expiries(t)[0]) > 23*time.Hour })
	}()
	kubectl(t, "-n", agentNS, "rollout", "restart", "ds/"+agentDS)
	ready(t)
	defer func() {
		if t.Failed() {
			_, msg := agentLog(t)
			t.Logf("connected: %s, certificates until %v\nagent:\n%s", metric(t, "kubeknock_agent_server_connected"), expiries(t), msg)
		}
	}()
	eventually(t, time.Minute, "short certificates", func() bool {
		l := expiries(t)
		return isConnected(t, "1")() && time.Until(l[len(l)-1]) < time.Minute+5*time.Second
	})
	check := streams(t)
	first := expiries(t)[0]
	eventually(t, 70*time.Second, "a renewal", func() bool { return expiries(t)[0].Sub(first) > 15*time.Second })
	if time.Now().After(first.Add(20 * time.Second)) {
		t.Error("the certificates were not renewed before their end")
	}
	serverPush2(t, "after-renewal")
	check()

	scale(t, agentNS, serverDeploy, 0)
	all := expiries(t)
	eventually(t, 75*time.Second, "all certificates are out of date", func() bool { return time.Now().After(all[len(all)-1].Add(time.Second)) })
	stillEnforced(t)
	scale(t, agentNS, serverDeploy, 1)
	eventually(t, time.Minute, "connected with new certificates", func() bool {
		return isConnected(t, "1")() && expiries(t)[0].After(time.Now())
	})
	serverPush2(t, "after-expiry")
}

// expiries returns when the certificates of the agents end, the earliest first.
func expiries(t *testing.T) (out []time.Time) {
	t.Helper()
	for _, v := range strings.Split(metric(t, "kubeknock_agent_certificate_expiry_timestamp_seconds"), ",") {
		f, _ := strconv.ParseFloat(v, 64) // an agent that has just started has none
		out = append(out, time.Unix(int64(f), 0))
	}
	slices.SortFunc(out, time.Time.Compare)
	return out
}

// controllerRestart: the controller only reports. Without it, rules stay in force and
// new pods are protected; afterwards the server learns what it missed.
func controllerRestart(t *testing.T) {
	const deploy = "deploy/kubeknock-agent-controller"
	scale(t, agentNS, deploy, 0)
	apply(t, pod("strict", "while-away"))
	defer kubectl(t, "-n", "strict", "delete", "pod", "while-away", "--wait=false")
	kubectl(t, "-n", "strict", "wait", "pod", "while-away", "--for=condition=Ready", "--timeout=60s")
	stillEnforced(t)
	expect(t, "strict/while-away", "tcp4", join(ext1v4, 8080), closed)
	known := func() bool {
		return strings.Contains(fmt.Sprint(api(t, "GET", "clusters/"+cluster+"/workloads", nil)), "while-away")
	}
	scale(t, agentNS, deploy, 1)
	eventually(t, 30*time.Second, "the server knows the new pod", known)
}

// logExport sends the events to a collector as well.
func logExport(t *testing.T) {
	helm(t, "logging.otlp.enabled=true", "logging.otlp.endpoint=http://hook.kubeknock-idp.svc:8080")
	defer func() { helm(t, "logging.otlp.enabled=false"); ready(t) }()
	ready(t)
	expect(t, "strict/c-none", "tcp4", join(ext2v4, 8103), closed)
	eventually(t, 30*time.Second, "the collector has the event", func() bool {
		for _, l := range strings.Split(kubectl(t, "-n", "kubeknock-idp", "logs", "hook", "--tail=-1"), "\n") {
			if strings.Contains(l, "/v1/logs") && strings.Contains(l, "strict/Pod/c-none") && strings.Contains(l, ext2v4) {
				return true
			}
		}
		return false
	})
	waitEvent(t, "the same event on stdout", func(e *event) bool {
		return e.Dst.IP == ext2v4 && e.Dst.Port == 8103 && strings.Contains(e.raw, "strict/Pod/c-none")
	})
}
