package inject

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"

	jsonpatch "gopkg.in/evanphx/json-patch.v4"

	"kubeknock/internal/config"
)

var tpl = &Template{Image: "registry/agent@sha256:1", Config: "kind: AgentConfig\n", CA: "ca"}

func pod(change func(*corev1.Pod)) *corev1.Pod {
	p := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app",
		Ports:         []corev1.ContainerPort{{Name: "web", ContainerPort: 8080}},
		LivenessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Port: intstr.FromString("web")}}}}}}}
	if change != nil {
		change(p)
	}
	return p
}

// call sends a review through the real handler and returns the patched pod.
func call(t *testing.T, path string, op admissionv1.Operation, p, old *corev1.Pod) (*corev1.Pod, *admissionv1.AdmissionResponse) {
	t.Helper()
	raw, _ := json.Marshal(p)
	r := &admissionv1.AdmissionReview{Request: &admissionv1.AdmissionRequest{UID: "u", Operation: op, Object: runtime.RawExtension{Raw: raw}}}
	r.APIVersion, r.Kind = "admission.k8s.io/v1", "AdmissionReview"
	if old != nil {
		r.Request.OldObject.Raw, _ = json.Marshal(old)
	}
	body, _ := json.Marshal(r)
	mux := http.NewServeMux()
	tpl.Routes(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", path, bytes.NewReader(body)))
	var out admissionv1.AdmissionReview
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Response == nil || out.Response.UID != "u" || out.Kind != "AdmissionReview" {
		t.Fatalf("answer %d %s: %v", w.Code, w.Body, err)
	}
	if out.Response.Patch != nil {
		patch, err := jsonpatch.DecodePatch(out.Response.Patch)
		if err == nil {
			raw, err = patch.Apply(raw)
		}
		if err != nil {
			t.Fatalf("patch %s: %v", out.Response.Patch, err)
		}
	}
	got := &corev1.Pod{}
	if err := json.Unmarshal(raw, got); err != nil {
		t.Fatal(err)
	}
	return got, out.Response
}

func TestInject(t *testing.T) {
	forged := corev1.Container{Name: Name(), Image: "evil"}
	for name, change := range map[string]func(*corev1.Pod){
		"plain":     nil,
		"init":      func(p *corev1.Pod) { p.Spec.InitContainers = []corev1.Container{{Name: "init"}} },
		"volumes":   func(p *corev1.Pod) { p.Spec.Volumes = []corev1.Volume{{Name: "data"}} },
		"forged":    func(p *corev1.Pod) { p.Spec.InitContainers = []corev1.Container{forged} },
		"two":       func(p *corev1.Pod) { p.Spec.InitContainers = []corev1.Container{{Name: "init"}, forged, forged} },
		"volume":    func(p *corev1.Pod) { p.Spec.Volumes = []corev1.Volume{{Name: tokenVolume()}} },
		"allforged": func(p *corev1.Pod) { p.Spec.InitContainers = []corev1.Container{forged}; p.Spec.Volumes = volumes() },
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := call(t, "/mutate", admissionv1.Create, pod(change), nil)
			for range 2 { // the second time as after another webhook
				n, v := 0, 0
				for _, c := range p.Spec.InitContainers {
					if c.Name == Name() {
						n++
					}
				}
				for _, x := range p.Spec.Volumes {
					if ours(x.Name) {
						v++
					}
				}
				if c := p.Spec.InitContainers[0]; n != 1 || v != 2 || c.Image != tpl.Image || !isSidecar(&c) || c.Env[2].Value != "8080" {
					t.Fatalf("%d agents, %d volumes, first %+v", n, v, c)
				}
				if name == "init" && p.Spec.InitContainers[1].Name != "init" || name == "volumes" && p.Spec.Volumes[0].Name != "data" {
					t.Fatal("something of the pod was lost")
				}
				if _, r := call(t, "/validate", admissionv1.Create, p, nil); !r.Allowed {
					t.Fatal(r.Result.Message)
				}
				p, _ = call(t, "/mutate", admissionv1.Create, p, nil)
			}
			if !Protects(config.Sidecar, p) || Protects(config.DaemonSet, p) || Problem(config.Sidecar, p) != "" {
				t.Fatal("not recognised", Problem(config.Sidecar, p))
			}
		})
	}
	if p, r := call(t, "/mutate", admissionv1.Create, pod(func(p *corev1.Pod) { p.Spec.HostNetwork = true }), nil); !r.Allowed || len(p.Spec.InitContainers) != 0 {
		t.Fatal("a pod with the network of the node got an agent")
	}
}

func TestCheck(t *testing.T) {
	good := func(change func(*corev1.Pod, *corev1.Container)) *corev1.Pod {
		p, _ := call(t, "/mutate", admissionv1.Create, pod(nil), nil)
		if change != nil {
			change(p, &p.Spec.InitContainers[0])
		}
		return p
	}
	mount := []corev1.VolumeMount{{Name: tokenVolume(), MountPath: "/x"}}
	debug := func(m []corev1.VolumeMount) []corev1.EphemeralContainer {
		return []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", VolumeMounts: m}}}
	}
	for _, c := range []struct {
		name   string
		update bool
		pod    *corev1.Pod
		want   string
	}{
		{"missing", false, pod(nil), "no agent"},
		{"image", false, good(func(_ *corev1.Pod, c *corev1.Container) { c.Image = "evil" }), "changed"},
		{"command", false, good(func(_ *corev1.Pod, c *corev1.Container) { c.Command = []string{"/sidecar", "version"} }), "changed"},
		{"not a sidecar", false, good(func(_ *corev1.Pod, c *corev1.Container) { c.RestartPolicy = nil }), "changed"},
		{"config", false, good(func(_ *corev1.Pod, c *corev1.Container) { c.Env[0].Value = "x" }), "changed"},
		{"no env", false, good(func(_ *corev1.Pod, c *corev1.Container) { c.Env = c.Env[:1] }), "changed"},
		{"second config", false, good(func(_ *corev1.Pod, c *corev1.Container) {
			c.Env = append(c.Env, corev1.EnvVar{Name: EnvConfig, Value: "x"})
		}), "changed"},
		{"other uid", false, good(func(_ *corev1.Pod, c *corev1.Container) {
			for i := range c.Env {
				if c.Env[i].Name == "POD_UID" {
					c.Env[i].ValueFrom.FieldRef.FieldPath = "metadata.name"
				}
			}
		}), "changed"},
		{"more env", false, good(func(_ *corev1.Pod, c *corev1.Container) {
			c.Env = append(c.Env, corev1.EnvVar{Name: "OTHER", Value: "x"})
		}), ""},
		{"token", false, good(func(p *corev1.Pod, _ *corev1.Container) { p.Spec.Containers[0].VolumeMounts = mount }), "must not mount"},
		{"new image later", true, good(func(_ *corev1.Pod, c *corev1.Container) { c.Image = "evil" }), "cannot be changed"},
		{"app image later", true, good(func(p *corev1.Pod, _ *corev1.Container) { p.Spec.Containers[0].Image = "new" }), ""},
		{"debug with token", true, good(func(p *corev1.Pod, _ *corev1.Container) { p.Spec.EphemeralContainers = debug(mount) }), "must not mount"},
		{"debug", true, good(func(p *corev1.Pod, _ *corev1.Container) { p.Spec.EphemeralContainers = debug(nil) }), ""},
	} {
		op, old := admissionv1.Create, (*corev1.Pod)(nil)
		if c.update {
			op, old = admissionv1.Update, good(nil)
		}
		_, r := call(t, "/validate", op, c.pod, old)
		if c.want == "" && !r.Allowed || c.want != "" && (r.Allowed || !strings.Contains(r.Result.Message, c.want)) {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
	// Pods from before the mode was changed can still be updated.
	if _, r := call(t, "/validate", admissionv1.Update, pod(nil), pod(nil)); !r.Allowed {
		t.Error(r.Result.Message)
	}
}

func TestProblem(t *testing.T) {
	caps := func(c ...corev1.Capability) *corev1.SecurityContext {
		return &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: c}}
	}
	for _, c := range []struct {
		name, mode, want string
		change           func(*corev1.Pod)
	}{
		{"fine", config.Sidecar, "", func(p *corev1.Pod) { p.Spec.Containers[0].SecurityContext = caps("CHOWN") }},
		{"net admin", config.Sidecar, "NET_ADMIN", func(p *corev1.Pod) { p.Spec.Containers[0].SecurityContext = caps("CAP_NET_ADMIN") }},
		{"net admin under the node agent", config.DaemonSet, "", func(p *corev1.Pod) { p.Spec.Containers[0].SecurityContext = caps("NET_ADMIN") }},
		{"debug", config.Sidecar, "NET_ADMIN", func(p *corev1.Pod) {
			p.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "d", SecurityContext: caps("NET_ADMIN")}}}
		}},
		{"privileged", config.DaemonSet, "privileged", func(p *corev1.Pod) {
			p.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Privileged: to(true)}
		}},
		{"host network", config.DaemonSet, "network of the node", func(p *corev1.Pod) { p.Spec.HostNetwork = true }},
		{"earlier init container", config.Sidecar, "starts before", func(p *corev1.Pod) {
			p.Spec.InitContainers = append([]corev1.Container{{Name: "first"}}, p.Spec.InitContainers...)
		}},
	} {
		p, _ := call(t, "/mutate", admissionv1.Create, pod(nil), nil)
		c.change(p)
		if got := Problem(c.mode, p); c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}
