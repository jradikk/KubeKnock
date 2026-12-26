// Package dnsmap remembers which names a pod's DNS answers gave to an address.
// The caller must pass only answers from trusted resolvers.
package dnsmap

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxRecords = 512 // answers read from one message
	maxChain   = 16  // CNAME records followed
	maxNames   = 64  // names kept for one address
)

// Answer is the useful part of one DNS reply.
type Answer struct {
	Name  string // the name that was asked for, in lower case, without the last dot
	Addrs []netip.Addr
	TTL   time.Duration // the smallest TTL on the way to the addresses
}

var errNotReply = errors.New("dnsmap: not a DNS reply with one question")

// Parse reads a reply. Only addresses that follow from the question, directly or
// through CNAME records, are returned; unrelated records are ignored.
func Parse(msg []byte) (Answer, error) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return Answer{}, err
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return Answer{}, err
	}
	if !h.Response || len(qs) != 1 {
		return Answer{}, errNotReply
	}
	a := Answer{Name: normal(qs[0].Name)}
	if h.RCode != dnsmessage.RCodeSuccess || qs[0].Class != dnsmessage.ClassINET {
		return a, nil
	}
	type target struct {
		name string
		ttl  uint32
	}
	type addr struct {
		ip  netip.Addr
		ttl uint32
	}
	cnames, addrs := map[string]target{}, map[string][]addr{}
	for range maxRecords {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return Answer{}, err
		}
		owner := normal(rh.Name)
		switch {
		case rh.Class == dnsmessage.ClassINET && rh.Type == dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return Answer{}, err
			}
			addrs[owner] = append(addrs[owner], addr{netip.AddrFrom4(r.A), rh.TTL})
		case rh.Class == dnsmessage.ClassINET && rh.Type == dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return Answer{}, err
			}
			addrs[owner] = append(addrs[owner], addr{netip.AddrFrom16(r.AAAA).Unmap(), rh.TTL})
		case rh.Class == dnsmessage.ClassINET && rh.Type == dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return Answer{}, err
			}
			cnames[owner] = target{normal(r.CNAME), rh.TTL}
		default:
			if err := p.SkipAnswer(); err != nil {
				return Answer{}, err
			}
		}
	}
	name, ttl := a.Name, ^uint32(0)
	for range maxChain {
		for _, x := range addrs[name] {
			a.Addrs = append(a.Addrs, x.ip)
			ttl = min(ttl, x.ttl)
		}
		next, ok := cnames[name]
		if len(a.Addrs) > 0 || !ok {
			break
		}
		name, ttl = next.name, min(ttl, next.ttl)
	}
	if len(a.Addrs) > 0 {
		a.TTL = time.Duration(ttl) * time.Second
	}
	return a, nil
}

func normal(n dnsmessage.Name) string { return strings.ToLower(strings.TrimSuffix(n.String(), ".")) }

// Map holds the names of one pod. It is safe for concurrent use.
type Map struct {
	grace time.Duration
	limit int
	mu    sync.Mutex
	names map[netip.Addr]map[string]time.Time // name to the time it is forgotten
}

// New returns a map that keeps names for their TTL plus grace, for at most limit
// addresses.
func New(grace time.Duration, limit int) *Map {
	return &Map{grace: grace, limit: max(limit, 1), names: map[netip.Addr]map[string]time.Time{}}
}

// Add records an answer.
func (m *Map) Add(a Answer, now time.Time) {
	if a.Name == "" {
		return
	}
	until := now.Add(a.TTL + m.grace)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ip := range a.Addrs {
		ip = ip.Unmap()
		e := m.names[ip]
		if e == nil {
			if len(m.names) >= m.limit {
				m.makeRoom(now)
			}
			e = map[string]time.Time{}
			m.names[ip] = e
		}
		if _, known := e[a.Name]; !known && len(e) >= maxNames {
			delete(e, oldest(e))
		}
		if until.After(e[a.Name]) {
			e[a.Name] = until
		}
	}
}

// Names returns the current names of an address in alphabetical order.
func (m *Map) Names(ip netip.Addr, now time.Time) []string {
	ip = ip.Unmap()
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for n, until := range m.names[ip] {
		if now.Before(until) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// makeRoom drops everything that has expired, or else the address whose names
// expire first.
func (m *Map) makeRoom(now time.Time) {
	var victim netip.Addr
	var first time.Time
	for ip, e := range m.names {
		var last time.Time
		for n, until := range e {
			if !now.Before(until) {
				delete(e, n)
			} else if until.After(last) {
				last = until
			}
		}
		if len(e) == 0 {
			delete(m.names, ip)
		} else if !victim.IsValid() || last.Before(first) {
			victim, first = ip, last
		}
	}
	if len(m.names) >= m.limit {
		delete(m.names, victim)
	}
}

func oldest(e map[string]time.Time) (name string) {
	var first time.Time
	for n, until := range e {
		if name == "" || until.Before(first) {
			name, first = n, until
		}
	}
	return name
}
