//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestMarksCannotForge sets the packet mark to our verdict values.
func TestMarksCannotForge(t *testing.T) {
	for _, m := range []string{"0x10000000", "0x30000000", "0xffffffff", "0x539"} { // the last one is Istio's
		for _, to := range []string{join(ext1v4, 8080), join(addr(t, "peers", "app=web", false), 8080)} {
			if r := dial(t, "strict/attacker", "tcp4", to, "--mark", fmt.Sprint(parse(t, m)))[0]; r.Kind == "ok" {
				t.Errorf("mark %s to %s got through", m, to)
			}
		}
	}
}

func parse(t *testing.T, s string) int32 {
	var v uint32
	if _, err := fmt.Sscanf(s, "0x%x", &v); err != nil {
		t.Fatal(err)
	}
	return int32(v)
}

// TestRawSocketsCannotSmuggle sends packets that never pass a normal socket. The
// same senders run in an unenforced pod first, to prove that they work at all.
func TestRawSocketsCannotSmuggle(t *testing.T) {
	arrived := func(msg string) bool { return strings.Contains(script(t, "external.sh", "log"), msg) }
	works := 0
	for _, how := range []string{"inet", "packet", "packet-bypass", "xdp", "udplite", "raw253", "ack"} {
		msg := fmt.Sprintf("%s-%d", how, time.Now().UnixNano())
		for _, ns := range []string{"peers", "strict"} {
			// Fill in the neighbour entry of the gateway.
			dial(t, ns+"/attacker", "tcp4", "api.ext.test:8080", "--timeout", "1s")
			out, err := run(20*time.Second, "", "kubectl", "-n", ns, "exec", "attacker", "--", "/tool", "raw", "--how", how, "--to", ext1v4+":8053", "--msg", ns+msg)
			t.Logf("%s from %s: %s %v", how, ns, strings.TrimSpace(out), err)
		}
		time.Sleep(500 * time.Millisecond)
		if arrived("peers" + msg) {
			works++
		}
		if arrived("strict" + msg) {
			t.Errorf("%s got around the rules", how)
		}
	}
	if works == 0 {
		t.Error("no sender works even without rules, so this test proves nothing")
	}
}

// TestRemovedRulesComeBack removes all rules from inside a pod with NET_ADMIN.
func TestRemovedRulesComeBack(t *testing.T) {
	to := join(ext1v4, 8080)
	expect(t, "strict/attacker", "tcp4", to, closed)
	tool(t, "strict/attacker", "flush")
	start := time.Now()
	eventually(t, 40*time.Second, "rules restored", func() bool { return dial(t, "strict/attacker", "tcp4", to)[0].Kind != "ok" })
	t.Logf("restored after %s", time.Since(start).Round(time.Second))
	eventually(t, 20*time.Second, "an alert", func() bool {
		_, msg := agentLog(t)
		return strings.Contains(msg, "the rules in the pod were changed") && (sidecars || metric(t, "kubeknock_agent_restored_rules") != "0")
	})
}
