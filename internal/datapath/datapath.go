// Package datapath intercepts the new connections of a pod. The rest of the agent
// uses only the interfaces in this file, so it can be tested without root.
package datapath

import (
	"net/netip"

	"kubeknock/internal/ocsf"
	"kubeknock/internal/packet"
)

// Verdict is the answer to one new connection.
type Verdict int

const (
	// Pending means that the handler keeps the Connection and decides it later.
	Pending Verdict = iota
	Allow
	Deny
	// Skip accepts this packet without remembering a verdict for the flow, so that
	// a later hook still sees the connection as new.
	Skip
	// Drop discards the packet silently. To the application this looks like waiting.
	Drop
)

// Connection is one packet that started a new flow and waits for a verdict.
type Connection struct {
	packet.Flow
	SYN      bool
	Ingress  bool // seen on the input hook
	Loopback bool // travels over the pod's own loopback interface
	Decide   func(Verdict) error
	// Process opened the connection. nil: unknown. The handler sets it.
	Process *ocsf.Process
}

// Handler receives the traffic of one pod. Its methods are called from a single
// goroutine per pod and must not block.
type Handler interface {
	Connection(*Connection) Verdict
	DNSReply(from netip.Addr, message []byte)
	// Existing is called once with connections that are older than the agent.
	Existing(f packet.Flow, ingress bool)
	Error(error)
}

// Mode selects the ruleset.
type Mode struct {
	Enforce  bool // false only observes: nothing is ever blocked
	FailOpen bool // let traffic pass while no agent is attached
}

// Pod is an attached pod.
type Pod interface {
	SetMode(Mode) error
	// SocketCgroup returns the cgroup ID of the pod-side socket with this local and
	// remote address, a listening socket included. ok is false if there is none.
	SocketCgroup(proto uint8, local, remote netip.AddrPort) (id uint64, ok bool)
	// NetNS returns the number of the pod's network namespace.
	NetNS() uint64
	// Addrs returns the addresses of the pod's interfaces.
	Addrs() []netip.Addr
	// Intact reports whether the rules in the pod are still the ones we loaded.
	Intact() (bool, error)
	// Queues returns how many packets wait in the queues, held ones included, and how
	// many the queues have lost since the pod was attached.
	Queues() (waiting, dropped uint64, err error)
	// Close stops handling packets but leaves the rules in place.
	Close() error
	// Detach removes the rules, then closes.
	Detach() error
}

// Attacher attaches to pods.
type Attacher interface {
	// Attach takes over the network namespace behind the file descriptor, which
	// stays owned by the caller.
	Attach(nsFD int, m Mode, h Handler) (Pod, error)
	// RemoveRules removes what an earlier agent left in a namespace that nobody is
	// attached to.
	RemoveRules(nsFD int) error
}
