package kube

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	metafake "k8s.io/client-go/metadata/fake"

	"kubeknock/internal/config"
	"kubeknock/internal/inventory"
	"kubeknock/internal/managed"
	"kubeknock/internal/rules"
)

func owned(kind, api, name string) []metav1.OwnerReference {
	yes := true
	return []metav1.OwnerReference{{APIVersion: api, Kind: kind, Name: name, UID: "uid-x", Controller: &yes}}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

func TestSource(t *testing.T) {
	ctx := t.Context()
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-abc-1", UID: "p1", Labels: map[string]string{"app": "web"},
		OwnerReferences: owned("ReplicaSet", "apps/v1", "web-abc")},
		Spec: corev1.PodSpec{NodeName: "n1", ServiceAccountName: "web", Containers: []corev1.Container{{Name: "c", Image: "dropped",
			Ports:          []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}},
			LivenessProbe:  &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Port: intstr.FromString("http")}}},
			ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{GRPC: &corev1.GRPCAction{Port: 9000}}},
			StartupProbe:   &corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Host: "elsewhere", Port: intstr.FromInt32(1)}}}}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIPs: []corev1.PodIP{{IP: "10.42.0.7"}, {IP: "fd00::7"}}}}
	tcp, port := corev1.ProtocolTCP, int32(8080)
	client := fake.NewClientset(pod, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop"}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}, Spec: corev1.NodeSpec{PodCIDR: "10.42.0.0/24", PodCIDRs: []string{"10.42.0.0/24", "fd00::/64"}}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"}, Spec: corev1.ServiceSpec{ClusterIPs: []string{"10.43.0.5"}, Ports: []corev1.ServicePort{{Port: 80, Protocol: tcp}}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-1", Labels: map[string]string{discoveryv1.LabelServiceName: "web"}},
			Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.42.0.7"}}}, Ports: []discoveryv1.EndpointPort{{Port: &port, Protocol: &tcp}}})
	scheme := metafake.NewTestScheme()
	if err := metav1.AddMetaToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	var objs []runtime.Object
	objs = append(objs, &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSet"},
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-abc", UID: "uid-x", OwnerReferences: owned("Deployment", "apps/v1", "web")}})
	inv := inventory.New()
	src, err := New(client, metafake.NewSimpleMetadataClient(scheme, objs...), inv, func(string) string { return config.DaemonSet })
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	go func() { _ = src.Run(ctx, func() { close(ready) }) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("never ready")
	}

	// Everything that existed must be there at once, not eventually.
	p := inv.Pod("p1")
	if p == nil || p.Workload != (rules.Workload{Kind: "Deployment", Name: "web"}) || p.ServiceAccount != "web" || len(p.IPs) != 2 {
		t.Fatalf("pod %+v", p)
	}
	if !slices.Equal(p.ProbePorts, []uint16{8080, 9000}) {
		t.Errorf("probe ports %v", p.ProbePorts)
	}
	for addr, port := range map[string]uint16{"10.43.0.5": 80, "10.42.0.7": 8080} {
		peer, known := inv.Peer(netip.MustParseAddr(addr), inventory.Port{Protocol: rules.TCP, Port: port})
		if !known || len(peer.Services) != 1 || peer.Services[0].Name != "web" {
			t.Errorf("%s: %+v, known %v", addr, peer, known)
		}
	}
	if _, known := inv.Peer(netip.MustParseAddr("fd00::99"), inventory.Port{}); known {
		t.Error("an address from a pod range must be unknown until its pod is seen")
	}

	// The labels of the namespace and of the pod count at once, without a new pod.
	if !p.Unmanaged {
		t.Error("managed without a label")
	}
	label := func(l map[string]string) {
		t.Helper()
		if _, err := client.CoreV1().Namespaces().Update(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop", Labels: l}}, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	label(map[string]string{managed.Label: "true"})
	eventually(t, "managed by its namespace", func() bool { p := inv.Pod("p1"); return !p.Unmanaged && !p.Restrictive })
	label(map[string]string{managed.Label: "true", managed.ModeLabel: "restrictive"})
	eventually(t, "strict by its namespace", func() bool { p := inv.Pod("p1"); return !p.Unmanaged && p.Restrictive })
	label(nil)
	eventually(t, "left alone again", func() bool { p := inv.Pod("p1"); return p.Unmanaged && !p.Restrictive })
	pod.Labels[managed.Label] = "true"
	if _, err := client.CoreV1().Pods("shop").Update(ctx, pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "managed by its own label", func() bool { return !inv.Pod("p1").Unmanaged })
	stray := pod.DeepCopy()
	stray.Namespace = "unknown"
	if x, err := src.convert(ctx, stray); x != nil || err == nil {
		t.Error("guessed without knowing the namespace")
	}

	// A finished pod no longer owns its address.
	done := pod.DeepCopy()
	done.Status.Phase = corev1.PodSucceeded
	if _, err := client.CoreV1().Pods("shop").Update(ctx, done, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "finished pod removed", func() bool { return inv.Pod("p1") == nil })

	// A pod with the same name but another UID, as in a StatefulSet.
	for _, uid := range []string{"p2", "p3"} {
		n := pod.DeepCopy()
		n.UID, n.OwnerReferences = types.UID(uid), nil
		_ = client.CoreV1().Pods("shop").Delete(context.Background(), n.Name, metav1.DeleteOptions{})
		if _, err := client.CoreV1().Pods("shop").Create(ctx, n, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		eventually(t, uid+" added", func() bool { return inv.Pod(uid) != nil })
	}
	if inv.Pod("p2") != nil || inv.Pod("p3").Workload.Kind != "Pod" {
		t.Error("the replaced pod is still there")
	}
	if err := client.CoreV1().Services("shop").Delete(ctx, "web", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "service removed", func() bool {
		peer, _ := inv.Peer(netip.MustParseAddr("10.42.0.7"), inventory.Port{Protocol: rules.TCP, Port: 8080})
		return len(peer.Services) == 0
	})
}
