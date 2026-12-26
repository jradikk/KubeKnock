// Package config reads the agent configuration.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"kubeknock/internal/eventlog"
	"kubeknock/internal/product"
	"kubeknock/internal/rules"
)

// Agent is the configuration file of the agent.
type Agent struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Cluster    struct {
		Name      string       `json:"name"`
		Resolvers []netip.Addr `json:"resolvers"`
	} `json:"cluster"`
	// Without a server the agent takes its rules from agent.rulesDir.
	Server struct {
		Address   string `json:"address"`
		CAFile    string `json:"caFile"`
		TokenFile string `json:"tokenFile"`
	} `json:"server"`
	Hold struct {
		// How long one packet is kept. The approval request always stays.
		PacketMaxAge struct {
			TCP metav1.Duration `json:"tcp"`
			UDP metav1.Duration `json:"udp"`
		} `json:"packetMaxAge"`
		MaxPerPod  int `json:"maxPerPod"`
		MaxPerNode int `json:"maxPerNode"`
	} `json:"hold"`
	Sync struct {
		Interval metav1.Duration `json:"interval"`
	} `json:"sync"`
	Agent    AgentSettings `json:"agent"`
	Defaults struct {
		Mode          rules.Mode      `json:"mode"`
		OnUnmatched   rules.Unmatched `json:"onUnmatched"`
		FailurePolicy string          `json:"failurePolicy"`
		// Namespaces that differ from FailurePolicy.
		NamespaceFailurePolicy map[string]string `json:"namespaceFailurePolicy"`
	} `json:"defaults"`
	CNI struct {
		Enabled            bool   `json:"enabled"`
		OnAgentUnavailable string `json:"onAgentUnavailable"`
		ConfDir            string `json:"confDir"`
		BinDir             string `json:"binDir"`
		RuntimeSocket      string `json:"runtimeSocket"`
	} `json:"cni"`
	Mesh struct {
		Namespace string `json:"namespace"`
		DaemonSet string `json:"daemonSet"`
	} `json:"mesh"`
	Datapath struct {
		ConntrackMarkMask string `json:"conntrackMarkMask"`
		// Only in the DaemonSet mode.
		ProcessAttribution bool `json:"processAttribution"`
	} `json:"datapath"`
	Logging struct {
		Level               string          `json:"level"`
		AggregationInterval metav1.Duration `json:"aggregationInterval"`
		// OTLP also sends the events to an OpenTelemetry collector.
		OTLP struct {
			Enabled  bool   `json:"enabled"`
			Endpoint string `json:"endpoint"` // http(s)://host:port, OTLP over HTTP
			CA       string `json:"ca"`       // PEM, for https
		} `json:"otlp"`
	} `json:"logging"`
	Metrics struct {
		Address string `json:"address"`
	} `json:"metrics"`

	Mask  uint32         `json:"-"`
	Level eventlog.Level `json:"-"`
}

// AgentSettings say who protects which pods, and where files are.
type AgentSettings struct {
	// Mode is for the whole cluster, NamespaceModes for namespaces that differ.
	Mode           string            `json:"mode"`
	NamespaceModes map[string]string `json:"namespaceModes"`
	StateDir       string            `json:"stateDir"`
	RulesDir       string            `json:"rulesDir"`
}

// The two agent modes.
const (
	DaemonSet = "daemonset"
	Sidecar   = "sidecar"
)

// ModeOf returns the agent mode of a namespace.
func (a *AgentSettings) ModeOf(namespace string) string {
	if m, ok := a.NamespaceModes[namespace]; ok {
		return m
	}
	return a.Mode
}

// FailOpen reports whether new connections of a namespace pass while the agent is
// down.
func (c *Agent) FailOpen(namespace string) bool {
	p, ok := c.Defaults.NamespaceFailurePolicy[namespace]
	if !ok {
		p = c.Defaults.FailurePolicy
	}
	return p == "open"
}

// Load reads and checks a file. Unknown fields are errors.
func Load(path string) (*Agent, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse reads and checks a configuration.
func Parse(b []byte) (*Agent, error) {
	c := &Agent{}
	c.Agent.Mode, c.Agent.StateDir = DaemonSet, "/var/lib/"+product.Slug()
	c.Defaults.Mode, c.Defaults.OnUnmatched, c.Defaults.FailurePolicy = rules.Permissive, "", "closed"
	c.CNI.Enabled, c.CNI.OnAgentUnavailable = true, "allow"
	c.Mesh.Namespace, c.Mesh.DaemonSet = "istio-system", "ztunnel"
	c.Datapath.ConntrackMarkMask, c.Datapath.ProcessAttribution = "0x30000000", true
	c.Logging.Level, c.Logging.AggregationInterval.Duration = "aggregated", time.Minute
	c.Metrics.Address = ":9464"
	c.Sync.Interval.Duration = 10 * time.Second
	c.Hold.PacketMaxAge.TCP.Duration, c.Hold.PacketMaxAge.UDP.Duration = 180*time.Second, 30*time.Second
	c.Hold.MaxPerPod, c.Hold.MaxPerNode = 256, 4096
	if err := yaml.UnmarshalStrict(b, c); err != nil {
		return nil, err
	}
	var errs []error
	bad := func(field string, v any) {
		errs = append(errs, fmt.Errorf("%s: unsupported value %q", field, fmt.Sprint(v)))
	}
	if c.APIVersion != product.APIVersion {
		bad("apiVersion", c.APIVersion)
	}
	if c.Kind != "AgentConfig" {
		bad("kind", c.Kind)
	}
	if c.Cluster.Name == "" {
		errs = append(errs, errors.New("cluster.name is required"))
	}
	if s := c.Server; s.Address != "" {
		if s.CAFile == "" || s.TokenFile == "" {
			errs = append(errs, errors.New("server.caFile and server.tokenFile are required with server.address"))
		}
		if c.Agent.RulesDir != "" {
			errs = append(errs, errors.New("agent.rulesDir and server.address exclude each other"))
		}
	}
	if d := c.Agent.StateDir; !filepath.IsAbs(d) || filepath.Clean(d) != d || d == "/" {
		bad("agent.stateDir", d)
	}
	if d := c.Sync.Interval.Duration; d < time.Second || d > time.Minute {
		bad("sync.interval", d)
	}
	sidecars := false
	for ns, m := range c.Agent.NamespaceModes {
		if m != DaemonSet && m != Sidecar {
			bad("agent.namespaceModes."+ns, m)
		}
		sidecars = sidecars || m == Sidecar
	}
	if m := c.Agent.Mode; m != DaemonSet && m != Sidecar {
		bad("agent.mode", m)
	}
	if (sidecars || c.Agent.Mode == Sidecar) && c.Server.Address == "" {
		errs = append(errs, errors.New("agent mode sidecar needs a server: only it can tell a sidecar who its peers are"))
	}
	if m := c.Defaults.Mode; m != rules.Permissive && m != rules.Restrictive {
		bad("defaults.mode", m)
	}
	switch c.Defaults.OnUnmatched {
	case "": // hold, if there is somebody to ask
		c.Defaults.OnUnmatched = rules.OnUnmatchedHold
		if c.Server.Address == "" {
			c.Defaults.OnUnmatched = rules.OnUnmatchedDeny
		}
	case rules.OnUnmatchedDeny:
	case rules.OnUnmatchedHold:
		if c.Server.Address == "" {
			errs = append(errs, errors.New("defaults.onUnmatched: hold needs a server, where the connections are approved"))
		}
	default:
		bad("defaults.onUnmatched", c.Defaults.OnUnmatched)
	}
	if h := c.Hold; h.PacketMaxAge.TCP.Duration < time.Second || h.PacketMaxAge.UDP.Duration < time.Second || h.MaxPerPod < 1 || h.MaxPerPod > 4096 || h.MaxPerNode < h.MaxPerPod {
		errs = append(errs, errors.New("hold: ages must be at least 1s, maxPerPod between 1 and 4096, and maxPerNode at least maxPerPod"))
	}
	if p := c.Defaults.FailurePolicy; p != "closed" && p != "open" {
		bad("defaults.failurePolicy", p)
	}
	for ns, p := range c.Defaults.NamespaceFailurePolicy {
		if p != "closed" && p != "open" {
			bad("defaults.namespaceFailurePolicy."+ns, p)
		}
	}
	if v := c.CNI.OnAgentUnavailable; v != "allow" && v != "block" {
		bad("cni.onAgentUnavailable", v)
	}
	if c.Logging.AggregationInterval.Duration < time.Second {
		bad("logging.aggregationInterval", c.Logging.AggregationInterval.Duration)
	}
	if o := c.Logging.OTLP; o.Enabled {
		u, err := url.Parse(o.Endpoint)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.User != nil {
			bad("logging.otlp.endpoint", o.Endpoint)
		} else if u.Scheme == "https" && o.CA == "" {
			errs = append(errs, errors.New("logging.otlp.ca is required with https"))
		}
	}
	var err error
	if c.Level, err = eventlog.ParseLevel(c.Logging.Level); err != nil {
		errs = append(errs, fmt.Errorf("logging.level: %w", err))
	}
	m, err := strconv.ParseUint(c.Datapath.ConntrackMarkMask, 0, 32)
	if err != nil {
		errs = append(errs, fmt.Errorf("datapath.conntrackMarkMask: %w", err))
	}
	c.Mask = uint32(m)
	return c, errors.Join(errs...)
}
