// Package kube fills the inventory from the Kubernetes API.
package kube

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	discoverylisters "k8s.io/client-go/listers/discovery/v1"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"kubeknock/internal/inject"
	"kubeknock/internal/inventory"
	"kubeknock/internal/managed"
	"kubeknock/internal/rules"
)

const (
	apiTimeout = 5 * time.Second
	maxOwners  = 10000
)

type kind int

const (
	podItem kind = iota
	serviceItem
	nodeItem
	namespaceItem
)

type item struct {
	kind            kind
	namespace, name string
}

// Source watches the API and keeps the inventory up to date.
type Source struct {
	inv     *inventory.Store
	meta    metadata.Interface
	factory informers.SharedInformerFactory
	pods    corelisters.PodLister
	svcs    corelisters.ServiceLister
	nodes   corelisters.NodeLister
	spaces  corelisters.NamespaceLister
	slices  discoverylisters.EndpointSliceLister
	synced  []cache.InformerSynced
	queue   workqueue.TypedRateLimitingInterface[item]
	modeOf  func(namespace string) string

	mu     sync.Mutex
	uids   map[item]string           // the UID stored for a pod name
	owners map[string]rules.Workload // resolved controllers
}

// New returns a source. Nothing happens until Run. modeOf returns the agent mode of
// a namespace.
func New(client kubernetes.Interface, meta metadata.Interface, inv *inventory.Store, modeOf func(namespace string) string) (*Source, error) {
	f := informers.NewSharedInformerFactoryWithOptions(client, 0, informers.WithTransform(trim))
	s := &Source{inv: inv, meta: meta, factory: f, modeOf: modeOf,
		pods: f.Core().V1().Pods().Lister(), svcs: f.Core().V1().Services().Lister(), nodes: f.Core().V1().Nodes().Lister(), spaces: f.Core().V1().Namespaces().Lister(),
		slices: f.Discovery().V1().EndpointSlices().Lister(),
		queue:  workqueue.NewTypedRateLimitingQueue(workqueue.NewTypedItemExponentialFailureRateLimiter[item](50*time.Millisecond, 30*time.Second)),
		uids:   map[item]string{}, owners: map[string]rules.Workload{}}
	for _, w := range []struct {
		informer cache.SharedIndexInformer
		key      func(metav1.Object) item
	}{
		{f.Core().V1().Pods().Informer(), func(o metav1.Object) item { return item{podItem, o.GetNamespace(), o.GetName()} }},
		{f.Core().V1().Services().Informer(), func(o metav1.Object) item { return item{serviceItem, o.GetNamespace(), o.GetName()} }},
		{f.Core().V1().Nodes().Informer(), func(metav1.Object) item { return item{kind: nodeItem} }},
		{f.Core().V1().Namespaces().Informer(), func(o metav1.Object) item { return item{kind: namespaceItem, name: o.GetName()} }},
		{f.Discovery().V1().EndpointSlices().Informer(), func(o metav1.Object) item {
			return item{serviceItem, o.GetNamespace(), o.GetLabels()[discoveryv1.LabelServiceName]}
		}},
	} {
		add := func(o any) {
			if d, ok := o.(cache.DeletedFinalStateUnknown); ok {
				o = d.Obj
			}
			if m, ok := o.(metav1.Object); ok {
				s.queue.Add(w.key(m))
			}
		}
		reg, err := w.informer.AddEventHandler(cache.ResourceEventHandlerFuncs{AddFunc: add, UpdateFunc: func(_, o any) { add(o) }, DeleteFunc: add})
		if err != nil {
			return nil, err
		}
		s.synced = append(s.synced, reg.HasSynced)
	}
	return s, nil
}

// trim drops what the agent never reads, because the cache holds every pod.
func trim(o any) (any, error) {
	if m, ok := o.(metav1.Object); ok {
		m.SetManagedFields(nil)
		m.SetAnnotations(nil)
	}
	switch v := o.(type) {
	case *corev1.Pod:
		for _, l := range [][]corev1.Container{v.Spec.Containers, v.Spec.InitContainers} {
			for i := range l {
				c := &l[i]
				l[i] = corev1.Container{Name: c.Name, Ports: c.Ports, LivenessProbe: c.LivenessProbe, ReadinessProbe: c.ReadinessProbe, StartupProbe: c.StartupProbe,
					RestartPolicy: c.RestartPolicy, SecurityContext: c.SecurityContext}
			}
		}
		for i := range v.Spec.EphemeralContainers {
			c := &v.Spec.EphemeralContainers[i].EphemeralContainerCommon
			*c = corev1.EphemeralContainerCommon{Name: c.Name, SecurityContext: c.SecurityContext}
		}
		v.Spec = corev1.PodSpec{Containers: v.Spec.Containers, InitContainers: v.Spec.InitContainers, EphemeralContainers: v.Spec.EphemeralContainers, NodeName: v.Spec.NodeName,
			ServiceAccountName: v.Spec.ServiceAccountName, HostNetwork: v.Spec.HostNetwork}
		v.Status = corev1.PodStatus{Phase: v.Status.Phase, PodIP: v.Status.PodIP, PodIPs: v.Status.PodIPs}
	case *corev1.Node:
		v.Spec = corev1.NodeSpec{PodCIDR: v.Spec.PodCIDR, PodCIDRs: v.Spec.PodCIDRs}
		v.Status = corev1.NodeStatus{}
	}
	return o, nil
}

// Run watches until the context ends. It calls ready once everything that existed
// at the start is in the inventory.
func (s *Source) Run(ctx context.Context, ready func()) error {
	s.factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), s.synced...) {
		return ctx.Err()
	}
	// The first pass is complete, owners included, before anything is decided.
	for _, i := range s.all() {
		if err := s.sync(ctx, i); err != nil {
			slog.Warn("inventory", "object", i.namespace+"/"+i.name, "error", err)
			s.queue.AddRateLimited(i)
		}
	}
	ready()
	go func() { <-ctx.Done(); s.queue.ShutDown() }()
	for {
		i, stop := s.queue.Get()
		if stop {
			return ctx.Err()
		}
		if err := s.sync(ctx, i); err != nil {
			slog.Warn("inventory", "object", i.namespace+"/"+i.name, "error", err)
			s.queue.AddRateLimited(i)
		} else {
			s.queue.Forget(i)
		}
		s.queue.Done(i)
	}
}

func (s *Source) all() []item {
	out := []item{{kind: nodeItem}}
	pods, _ := s.pods.List(labels.Everything()) // listing from a cache cannot fail
	for _, p := range pods {
		out = append(out, item{podItem, p.Namespace, p.Name})
	}
	svcs, _ := s.svcs.List(labels.Everything())
	for _, v := range svcs {
		out = append(out, item{serviceItem, v.Namespace, v.Name})
	}
	return out
}

func (s *Source) sync(ctx context.Context, i item) error {
	switch i.kind {
	case podItem:
		return s.syncPod(ctx, i)
	case serviceItem:
		return s.syncService(i)
	case namespaceItem:
		return s.syncNamespace(i)
	}
	return s.syncNodes()
}

func (s *Source) syncPod(ctx context.Context, i item) error {
	p, err := s.pods.Pods(i.namespace).Get(i.name)
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	s.mu.Lock()
	old := s.uids[i]
	gone := err != nil || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed // the address may be reused
	if gone {
		delete(s.uids, i)
	} else {
		s.uids[i] = string(p.UID)
	}
	s.mu.Unlock()
	if old != "" && (gone || old != string(p.UID)) {
		s.inv.DeletePod(old)
	}
	if gone {
		return nil
	}
	out, err := s.convert(ctx, p)
	if out == nil {
		return err // whatever was known about it stays
	}
	s.inv.SetPod(out) // even with an unresolved owner: its address is known
	return err
}

// FetchPod reads one pod from the API, for a pod that the watch has not seen yet.
func (s *Source) FetchPod(ctx context.Context, client kubernetes.Interface, namespace, name string) (*inventory.Pod, error) {
	p, err := client.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return s.convert(ctx, p)
}

// syncNamespace looks again at the pods for which the labels of the namespace make a
// difference now.
func (s *Source) syncNamespace(i item) error {
	n, err := s.spaces.Get(i.name)
	if apierrors.IsNotFound(err) {
		return nil // its pods are gone, too
	}
	if err != nil {
		return err
	}
	pods, err := s.pods.Pods(i.name).List(labels.Everything())
	if err != nil {
		return err
	}
	for _, p := range pods {
		w, old := managed.Of(n.Labels, p.Labels), s.inv.Pod(string(p.UID))
		if old == nil || old.Unmanaged == w.Managed || old.Restrictive != w.Restrictive {
			s.queue.Add(item{podItem, p.Namespace, p.Name})
		}
	}
	return nil
}

func (s *Source) namespaceLabels(ctx context.Context, name string) (map[string]string, error) {
	if n, err := s.spaces.Get(name); err == nil {
		return n.Labels, nil
	}
	// It is so new that the watch has not seen it yet.
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	m, err := s.meta.Resource(corev1.SchemeGroupVersion.WithResource("namespaces")).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("namespace of the pod: %w", err)
	}
	return m.Labels, nil
}

// convert returns no pod if it cannot tell whether the pod is managed.
func (s *Source) convert(ctx context.Context, p *corev1.Pod) (*inventory.Pod, error) {
	space, err := s.namespaceLabels(ctx, p.Namespace)
	if err != nil {
		return nil, err
	}
	wish := managed.Of(space, p.Labels)
	out := &inventory.Pod{UID: string(p.UID), Namespace: p.Namespace, Name: p.Name, Node: p.Spec.NodeName, ServiceAccount: p.Spec.ServiceAccountName,
		Labels: p.Labels, HostNetwork: p.Spec.HostNetwork, ProbePorts: inject.ProbePorts(&p.Spec)}
	for _, a := range p.Status.PodIPs {
		if ip, err := netip.ParseAddr(a.IP); err == nil {
			out.IPs = append(out.IPs, ip.Unmap())
		}
	}
	mode := s.modeOf(p.Namespace)
	out.Sidecar, out.Unenforceable = inject.Protects(mode, p), inject.Problem(mode, p)
	out.Unmanaged, out.Restrictive = !wish.Managed && !out.Sidecar, wish.Restrictive
	out.Workload, err = s.workload(ctx, p)
	return out, err
}

// workload finds the topmost well-known controller of a pod. Its name is read from
// the API and never guessed from labels, which the pod's author controls.
func (s *Source) workload(ctx context.Context, p *corev1.Pod) (rules.Workload, error) {
	o := metav1.GetControllerOf(p)
	if o == nil {
		return rules.Workload{Kind: "Pod", Name: p.Name}, nil
	}
	w := rules.Workload{Kind: o.Kind, Name: o.Name}
	gv, err := schema.ParseGroupVersion(o.APIVersion)
	if err != nil {
		return w, nil
	}
	var res schema.GroupVersionResource
	switch (schema.GroupKind{Group: gv.Group, Kind: o.Kind}) {
	case schema.GroupKind{Group: "apps", Kind: "ReplicaSet"}:
		res = gv.WithResource("replicasets")
	case schema.GroupKind{Group: "batch", Kind: "Job"}:
		res = gv.WithResource("jobs")
	default:
		return w, nil
	}
	k := string(o.UID)
	s.mu.Lock()
	known, ok := s.owners[k]
	s.mu.Unlock()
	if ok {
		return known, nil
	}
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	m, err := s.meta.Resource(res).Namespace(p.Namespace).Get(ctx, o.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return w, nil // deleted while its pod is still running
	}
	if err != nil {
		return w, fmt.Errorf("owner of the pod: %w", err)
	}
	if up := metav1.GetControllerOf(m); up != nil && m.UID == o.UID {
		w = rules.Workload{Kind: up.Kind, Name: up.Name}
	}
	s.mu.Lock()
	if len(s.owners) >= maxOwners {
		clear(s.owners)
	}
	s.owners[k] = w
	s.mu.Unlock()
	return w, nil
}

func (s *Source) syncService(i item) error {
	if i.name == "" {
		return nil // an EndpointSlice without a Service
	}
	v, err := s.svcs.Services(i.namespace).Get(i.name)
	if apierrors.IsNotFound(err) {
		s.inv.DeleteService(i.namespace, i.name)
		return nil
	}
	if err != nil {
		return err
	}
	sl, err := s.slices.EndpointSlices(i.namespace).List(labels.SelectorFromSet(labels.Set{discoveryv1.LabelServiceName: i.name}))
	if err != nil {
		return err
	}
	s.inv.SetService(service(v, sl))
	return nil
}

func service(v *corev1.Service, sl []*discoveryv1.EndpointSlice) *inventory.Service {
	out := &inventory.Service{Namespace: v.Namespace, Name: v.Name}
	ips := append(append([]string{}, v.Spec.ClusterIPs...), v.Spec.ExternalIPs...)
	for _, in := range v.Status.LoadBalancer.Ingress {
		ips = append(ips, in.IP)
	}
	for _, a := range ips {
		if ip, err := netip.ParseAddr(a); err == nil && !slices.Contains(out.IPs, ip) { // "None" and "" are not addresses
			out.IPs = append(out.IPs, ip)
		}
	}
	for _, p := range v.Spec.Ports {
		if n, ok := protocol(p.Protocol); ok {
			out.Ports = append(out.Ports, inventory.Port{Protocol: n, Port: uint16(p.Port)})
		}
	}
	for _, s := range sl {
		for _, e := range s.Endpoints {
			for _, a := range e.Addresses {
				ip, err := netip.ParseAddr(a)
				if err != nil {
					continue // an FQDN slice
				}
				for _, p := range s.Ports {
					if p.Port == nil || p.Protocol == nil {
						continue
					}
					if n, ok := protocol(*p.Protocol); ok {
						out.Endpoints = append(out.Endpoints, inventory.Endpoint{Addr: ip, Port: inventory.Port{Protocol: n, Port: uint16(*p.Port)}})
					}
				}
			}
		}
	}
	return out
}

func protocol(p corev1.Protocol) (rules.Protocol, bool) {
	switch p {
	case corev1.ProtocolTCP, "":
		return rules.TCP, true
	case corev1.ProtocolUDP:
		return rules.UDP, true
	}
	return 0, false
}

func (s *Source) syncNodes() error {
	nodes, err := s.nodes.List(labels.Everything())
	if err != nil {
		return err
	}
	var out []netip.Prefix
	for _, n := range nodes {
		for _, c := range append([]string{n.Spec.PodCIDR}, n.Spec.PodCIDRs...) {
			if p, err := netip.ParsePrefix(c); err == nil && !slices.Contains(out, p.Masked()) {
				out = append(out, p.Masked())
			}
		}
	}
	s.inv.SetPodCIDRs(out)
	return nil
}
