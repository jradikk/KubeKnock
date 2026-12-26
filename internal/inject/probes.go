package inject

import (
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// ProbePorts lists the TCP ports that the kubelet probes.
func ProbePorts(spec *corev1.PodSpec) (out []uint16) {
	for _, l := range [][]corev1.Container{spec.InitContainers, spec.Containers} {
		for i := range l {
			c := &l[i]
			for _, p := range []*corev1.Probe{c.LivenessProbe, c.ReadinessProbe, c.StartupProbe} {
				if p == nil {
					continue
				}
				var port int32
				switch {
				case p.HTTPGet != nil && p.HTTPGet.Host == "": // with a host set, the probe goes elsewhere
					port = portNumber(c, p.HTTPGet.Port)
				case p.TCPSocket != nil && p.TCPSocket.Host == "":
					port = portNumber(c, p.TCPSocket.Port)
				case p.GRPC != nil:
					port = p.GRPC.Port
				}
				if port > 0 && port <= 65535 && !slices.Contains(out, uint16(port)) {
					out = append(out, uint16(port))
				}
			}
		}
	}
	return out
}

func portNumber(c *corev1.Container, p intstr.IntOrString) int32 {
	if p.Type == intstr.Int {
		return p.IntVal
	}
	for _, x := range c.Ports {
		if x.Name == p.StrVal {
			return x.ContainerPort
		}
	}
	return int32(p.IntValue()) // a number written as text, or 0
}
