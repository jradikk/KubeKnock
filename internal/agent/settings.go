package agent

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"kubeknock/internal/config"
	"kubeknock/internal/hold"
	"kubeknock/internal/rules"
)

const (
	dnsGrace = 60 * time.Second
	maxStats = 50_000 // groups of connections that wait to be reported
)

// NewSettings returns what follows from the configuration in both agent modes.
func NewSettings(c *config.Agent, mode string) (Settings, error) {
	s := Settings{Cluster: c.Cluster.Name, AgentMode: mode, DefaultMode: c.Defaults.Mode, OnUnmatched: c.Defaults.OnUnmatched, FailOpen: c.FailOpen, Resolvers: c.Cluster.Resolvers, DNSGrace: dnsGrace}
	if len(s.Resolvers) == 0 {
		var err error
		if s.Resolvers, err = resolversFrom("/etc/resolv.conf"); err != nil {
			return s, err
		}
	}
	if c.Server.Address != "" {
		s.Stats = hold.NewAttempts(hold.MaxPending)
		s.Stats.Total = maxStats
	}
	if c.Defaults.OnUnmatched == rules.OnUnmatchedHold {
		s.Held = hold.NewTable(hold.Limits{PerPod: c.Hold.MaxPerPod, PerNode: c.Hold.MaxPerNode, TCPAge: c.Hold.PacketMaxAge.TCP.Duration, UDPAge: c.Hold.PacketMaxAge.UDP.Duration}, time.Now)
		s.Attempts = hold.NewAttempts(hold.MaxPending)
	}
	return s, nil
}

func resolversFrom(path string) (out []netip.Addr, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	for s := bufio.NewScanner(f); s.Scan(); {
		if w := strings.Fields(s.Text()); len(w) > 1 && w[0] == "nameserver" {
			if a, err := netip.ParseAddr(w[1]); err == nil {
				out = append(out, a.Unmap())
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no DNS server in %s; set cluster.resolvers", path)
	}
	return out, nil
}
