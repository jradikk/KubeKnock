package datapath

import (
	"encoding/binary"
	"fmt"
	"math/bits"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	queueOut  = 100 // to 103
	queueIn   = 104 // to 107
	queueDNS  = 110
	fanout    = 4
	outputPri = -140 // after conntrack (-200), before destination NAT (-100)
)

// marks holds the two verdict bits inside the configured conntrack mark mask.
type marks struct{ mask, allow, deny uint32 }

func newMarks(mask uint32) (marks, error) {
	if bits.OnesCount32(mask) != 2 {
		return marks{}, fmt.Errorf("conntrack mark mask %#x must have exactly two bits", mask)
	}
	low := mask & -mask
	return marks{mask, low, mask &^ low}, nil
}

type rule = []expr.Any

func u32(v uint32) []byte { return binaryutil.NativeEndian.PutUint32(v) }

func ctMark(m marks, v uint32) rule {
	return rule{&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: u32(m.mask), Xor: u32(0)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: u32(v)}}
}

func ctState(bit uint32) rule {
	return rule{&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: u32(bit), Xor: u32(0)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: u32(0)}}
}

func l4proto(op expr.CmpOp, p ...byte) (r rule) {
	for _, x := range p {
		r = append(r, &expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: op, Register: 1, Data: []byte{x}})
	}
	return r
}

func queue(num, total uint16, bypass bool) *expr.Queue {
	q := &expr.Queue{Num: num, Total: total}
	if bypass {
		q.Flag = expr.QueueFlagBypass
	}
	return q
}

func verdict(k expr.VerdictKind) *expr.Verdict { return &expr.Verdict{Kind: k} }

func join(parts ...any) (r rule) {
	for _, p := range parts {
		switch x := p.(type) {
		case rule:
			r = append(r, x...)
		case expr.Any:
			r = append(r, x)
		}
	}
	return r
}

// connRules returns the rules of the output or the input chain. SPEC section 5.1
// shows the same rules in nft syntax and explains them.
func connRules(m marks, mode Mode, input bool) []rule {
	var out []rule
	first := uint16(queueOut)
	if input {
		first = queueIn
		out = append(out, join(ctState(expr.CtStateBitESTABLISHED), l4proto(expr.CmpOpEq, unix.IPPROTO_UDP),
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, 53)},
			queue(queueDNS, 1, true)))
	}
	out = append(out, join(ctMark(m, m.allow), verdict(expr.VerdictAccept)))
	if mode.Enforce {
		out = append(out,
			// The kernel's own reset inherits the mark and would be rejected again.
			join(ctMark(m, m.deny), ctState(expr.CtStateBitRELATED), verdict(expr.VerdictAccept)),
			join(ctMark(m, m.deny), l4proto(expr.CmpOpEq, unix.IPPROTO_TCP), &expr.Reject{Type: unix.NFT_REJECT_TCP_RST}),
			join(ctMark(m, m.deny), &expr.Reject{Type: unix.NFT_REJECT_ICMPX_UNREACH, Code: unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED}))
	}
	for _, p := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		out = append(out, join(ctState(expr.CtStateBitNEW), l4proto(expr.CmpOpEq, p), queue(first, fanout, !mode.Enforce || mode.FailOpen)))
		if mode.Enforce {
			// Neither new nor part of a checked flow. Only a raw socket sends these.
			out = append(out, join(ctState(expr.CtStateBitINVALID), l4proto(expr.CmpOpEq, p), verdict(expr.VerdictDrop)))
		}
	}
	if mode.Enforce {
		out = append(out, join(l4proto(expr.CmpOpNeq, unix.IPPROTO_TCP, unix.IPPROTO_UDP, unix.IPPROTO_ICMP, unix.IPPROTO_ICMPV6), verdict(expr.VerdictDrop)))
	}
	return out
}

// guardRules drop frames that have no route, which are those from AF_PACKET.
func guardRules() []rule {
	return []rule{
		{&expr.Meta{Key: expr.MetaKeyPROTOCOL, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, unix.ETH_P_ARP)}, verdict(expr.VerdictAccept)},
		// Loading the route class fails, and so ends the rule, when there is no route.
		{&expr.Meta{Key: expr.MetaKeyRTCLASSID, Register: 1}, verdict(expr.VerdictAccept)},
		{verdict(expr.VerdictDrop)},
	}
}

func tables(name string) []*nftables.Table {
	return []*nftables.Table{{Name: name, Family: nftables.TableFamilyINet}, {Name: name, Family: nftables.TableFamilyNetdev}}
}

// load replaces our tables in one transaction, so there is no moment without rules.
func load(c *nftables.Conn, name string, m marks, mode Mode, devices []string) error {
	remove(c, name)
	t := tables(name)
	inet := c.AddTable(t[0])
	accept := nftables.ChainPolicyAccept
	for _, d := range []struct {
		name  string
		hook  *nftables.ChainHook
		pri   nftables.ChainPriority
		input bool
	}{{"output", nftables.ChainHookOutput, outputPri, false}, {"input", nftables.ChainHookInput, 0, true}} {
		ch := c.AddChain(&nftables.Chain{Name: d.name, Table: inet, Type: nftables.ChainTypeFilter, Hooknum: d.hook, Priority: nftables.ChainPriorityRef(d.pri), Policy: &accept})
		for _, r := range connRules(m, mode, d.input) {
			c.AddRule(&nftables.Rule{Table: inet, Chain: ch, Exprs: r})
		}
	}
	if mode.Enforce && len(devices) > 0 {
		netdev := c.AddTable(t[1])
		for i, dev := range devices {
			ch := c.AddChain(&nftables.Chain{Name: fmt.Sprintf("egress%d", i), Table: netdev, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookEgress, Priority: nftables.ChainPriorityRef(0), Policy: &accept, Device: dev})
			for _, r := range guardRules() {
				c.AddRule(&nftables.Rule{Table: netdev, Chain: ch, Exprs: r})
			}
		}
	}
	return c.Flush()
}

// remove queues the removal of our tables. Adding a table first makes it succeed
// when the table does not exist.
func remove(c *nftables.Conn, name string) {
	for _, t := range tables(name) {
		c.AddTable(t)
		c.DelTable(t)
	}
}
