// Package inject puts the agent into pods as a sidecar, and recognises pods that
// have it.
package inject

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"kubeknock/internal/config"
	"kubeknock/internal/product"
)

// The environment of the sidecar.
const (
	EnvConfig     = "AGENT_CONFIG"
	EnvCA         = "SERVER_CA"
	EnvProbePorts = "PROBE_PORTS"
	RunDir        = "/run/agent"
	TokenDir      = "/var/run/secrets/server"
)

// Name is the name of the container. Whoever has it is replaced.
func Name() string { return product.Slug() + "-agent" }

func tokenVolume() string { return product.Slug() + "-token" }
func runVolume() string   { return product.Slug() + "-run" }

func ours(volume string) bool { return volume == tokenVolume() || volume == runVolume() }

func find(p *corev1.Pod) int {
	return slices.IndexFunc(p.Spec.InitContainers, func(c corev1.Container) bool { return c.Name == Name() })
}

// Protects reports whether the pod has its own agent. In a namespace of the
// DaemonSet mode this is never so, whatever the pod claims.
func Protects(mode string, p *corev1.Pod) bool {
	i := find(p)
	return mode == config.Sidecar && !p.Spec.HostNetwork && i >= 0 && isSidecar(&p.Spec.InitContainers[i])
}

func isSidecar(c *corev1.Container) bool {
	return c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways
}

// Problem says why the protection of a pod is weaker than it should be. An empty
// answer is good.
func Problem(mode string, p *corev1.Pod) string {
	if p.Spec.HostNetwork {
		return "the pod uses the network of the node"
	}
	sidecar := Protects(mode, p)
	var debug []corev1.Container
	for i := range p.Spec.EphemeralContainers {
		debug = append(debug, corev1.Container(p.Spec.EphemeralContainers[i].EphemeralContainerCommon))
	}
	for _, l := range [][]corev1.Container{p.Spec.InitContainers, p.Spec.Containers, debug} {
		for i := range l {
			c := &l[i]
			if s := c.SecurityContext; s != nil && c.Name != Name() {
				if s.Privileged != nil && *s.Privileged {
					return fmt.Sprintf("container %q is privileged and can remove the rules", c.Name)
				}
				if s.Capabilities != nil && sidecar {
					for _, x := range s.Capabilities.Add {
						if x := strings.TrimPrefix(strings.ToUpper(string(x)), "CAP_"); x == "NET_ADMIN" || x == "SYS_ADMIN" || x == "ALL" {
							return fmt.Sprintf("container %q has %s and can remove the rules of the sidecar", c.Name, x)
						}
					}
				}
			}
		}
	}
	if sidecar {
		if i := find(p); i > 0 {
			return fmt.Sprintf("init container %q starts before the sidecar", p.Spec.InitContainers[0].Name)
		}
	}
	return ""
}

// Template is what every sidecar has in common.
type Template struct {
	Image      string                      `json:"image"`
	PullPolicy corev1.PullPolicy           `json:"pullPolicy"`
	Config     string                      `json:"config"` // the text of an AgentConfig
	Resources  corev1.ResourceRequirements `json:"resources"`
	CA         string                      `json:"-"`
}

func field(name, path string) corev1.EnvVar {
	return corev1.EnvVar{Name: name, ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: path}}}
}

func to[T any](v T) *T { return &v }

func (t *Template) container(p *corev1.Pod) *corev1.Container {
	var ports []string
	for _, n := range ProbePorts(&p.Spec) {
		ports = append(ports, strconv.Itoa(int(n)))
	}
	return &corev1.Container{Name: Name(), Image: t.Image, ImagePullPolicy: t.PullPolicy, Command: []string{"/sidecar"}, Args: []string{"run"},
		RestartPolicy: to(corev1.ContainerRestartPolicyAlways),
		Env: []corev1.EnvVar{{Name: EnvConfig, Value: t.Config}, {Name: EnvCA, Value: t.CA}, {Name: EnvProbePorts, Value: strings.Join(ports, ",")},
			field("POD_NAME", "metadata.name"), field("POD_NAMESPACE", "metadata.namespace"), field("POD_UID", "metadata.uid"),
			field("HOST_IPS", "status.hostIPs"), field("SERVICE_ACCOUNT", "spec.serviceAccountName"),
			{Name: "GOMEMLIMIT", ValueFrom: &corev1.EnvVarSource{ResourceFieldRef: &corev1.ResourceFieldSelector{Resource: "limits.memory"}}}},
		Resources: t.Resources,
		// The other containers wait until this succeeds.
		StartupProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"/sidecar", "ready"}}}, PeriodSeconds: 1, TimeoutSeconds: 5, FailureThreshold: 120},
		SecurityContext: &corev1.SecurityContext{RunAsUser: to(int64(0)), RunAsGroup: to(int64(0)), RunAsNonRoot: to(false), Privileged: to(false), AllowPrivilegeEscalation: to(false), ReadOnlyRootFilesystem: to(true),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			// NET_ADMIN loads the rules and decides packets. NET_RAW reserves the AF_XDP
			// queues, which would bypass the rules.
			Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}, Add: []corev1.Capability{"NET_ADMIN", "NET_RAW"}}},
		VolumeMounts: []corev1.VolumeMount{{Name: tokenVolume(), MountPath: TokenDir, ReadOnly: true}, {Name: runVolume(), MountPath: RunDir}}}
}

func volumes() []corev1.Volume {
	return []corev1.Volume{
		// Good only for enrolling with the server, and only as this pod.
		{Name: tokenVolume(), VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{DefaultMode: to(int32(0o400)), Sources: []corev1.VolumeProjection{
			{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Audience: "kubeknock-server", ExpirationSeconds: to(int64(3600)), Path: "token"}}}}}},
		{Name: runVolume(), VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}}},
	}
}

type operation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// Patch returns the JSON patch that makes the agent the first init container. It
// touches nothing else, so that fields which this version does not know survive.
func (t *Template) Patch(p *corev1.Pod) ([]byte, error) {
	var ops []operation
	left := len(p.Spec.InitContainers)
	for i := left - 1; i >= 0; i-- { // from the end, so that the numbers stay right
		if p.Spec.InitContainers[i].Name == Name() {
			ops, left = append(ops, operation{Op: "remove", Path: fmt.Sprintf("/spec/initContainers/%d", i)}), left-1
		}
	}
	if len(p.Spec.InitContainers) == 0 {
		ops = append(ops, operation{"add", "/spec/initContainers", []any{t.container(p)}})
	} else {
		ops = append(ops, operation{"add", "/spec/initContainers/0", t.container(p)})
	}
	for i := len(p.Spec.Volumes) - 1; i >= 0; i-- {
		if ours(p.Spec.Volumes[i].Name) {
			ops = append(ops, operation{Op: "remove", Path: fmt.Sprintf("/spec/volumes/%d", i)})
		}
	}
	if len(p.Spec.Volumes) == 0 {
		ops = append(ops, operation{"add", "/spec/volumes", volumes()})
	} else {
		for _, v := range volumes() {
			ops = append(ops, operation{"add", "/spec/volumes/-", v})
		}
	}
	return json.Marshal(ops)
}

// Wanted reports whether a new pod gets a sidecar.
func Wanted(p *corev1.Pod) bool {
	return !p.Spec.HostNetwork && (p.Spec.OS == nil || p.Spec.OS.Name != corev1.Windows)
}

var (
	errMissing = errors.New("the pod has no agent, or a changed one; something replaced it after it was added")
	errImage   = errors.New("the image of the agent cannot be changed in a running pod")
)

// Check refuses a pod that would undermine its own protection. old is nil for a
// new pod.
func (t *Template) Check(p, old *corev1.Pod) error {
	if !Wanted(p) {
		return nil
	}
	mounts := func(name string, l []corev1.VolumeMount) error {
		for _, m := range l {
			if name != Name() && ours(m.Name) {
				return fmt.Errorf("container %q must not mount %q, which belongs to the agent", name, m.Name)
			}
		}
		return nil
	}
	for _, l := range [][]corev1.Container{p.Spec.InitContainers, p.Spec.Containers} {
		for i := range l {
			if err := mounts(l[i].Name, l[i].VolumeMounts); err != nil {
				return err
			}
		}
	}
	for i := range p.Spec.EphemeralContainers {
		if err := mounts(p.Spec.EphemeralContainers[i].Name, p.Spec.EphemeralContainers[i].VolumeMounts); err != nil {
			return err
		}
	}
	i := find(p)
	if old != nil {
		if j := find(old); j >= 0 && (i < 0 || p.Spec.InitContainers[i].Image != old.Spec.InitContainers[j].Image) {
			return errImage
		}
		return nil
	}
	if i < 0 {
		return errMissing
	}
	c, want := &p.Spec.InitContainers[i], t.container(p)
	if !isSidecar(c) || c.Image != want.Image || !slices.Equal(c.Command, want.Command) || !slices.Equal(c.Args, want.Args) || !sameEnv(c.Env, want.Env) {
		return errMissing
	}
	return nil
}

// sameEnv reports whether every variable that we set is there once and unchanged.
// Other webhooks may add their own. Of two with the same name, the last would count.
func sameEnv(have, want []corev1.EnvVar) bool {
	for _, w := range want {
		n := 0
		for _, h := range have {
			if h.Name != w.Name {
				continue
			}
			if n++; h.Value != w.Value || (h.ValueFrom == nil) != (w.ValueFrom == nil) {
				return false
			}
			if w.ValueFrom != nil && w.ValueFrom.FieldRef != nil && (h.ValueFrom.FieldRef == nil || h.ValueFrom.FieldRef.FieldPath != w.ValueFrom.FieldRef.FieldPath) {
				return false
			}
		}
		if n != 1 {
			return false
		}
	}
	return true
}
