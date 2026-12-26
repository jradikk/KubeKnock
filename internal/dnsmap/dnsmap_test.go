package dnsmap

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var now = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func reply(t testing.TB, code dnsmessage.RCode, q string, rs ...dnsmessage.Resource) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true, RCode: code},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(q), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}, Answers: rs}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func a(name, ip string, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: ttl},
		Body: &dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()}}
}

func cname(name, to string, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: ttl},
		Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(to)}}
}

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  []byte
		want []string
		ttl  time.Duration
	}{
		{"addresses", reply(t, 0, "API.example.com.", a("api.example.com.", "192.0.2.1", 60), a("api.example.com.", "192.0.2.2", 30)), []string{"192.0.2.1", "192.0.2.2"}, 30 * time.Second},
		{"cname chain in any order", reply(t, 0, "api.example.com.", a("x.cdn.net.", "192.0.2.1", 300), cname("api.example.com.", "x.cdn.net.", 5)), []string{"192.0.2.1"}, 5 * time.Second},
		{"unrelated record is ignored", reply(t, 0, "api.example.com.", a("bank.example.", "192.0.2.9", 60)), nil, 0},
		{"cname loop ends", reply(t, 0, "api.example.com.", cname("api.example.com.", "b.example.", 5), cname("b.example.", "api.example.com.", 5)), nil, 0},
		{"no such name", reply(t, dnsmessage.RCodeNameError, "api.example.com."), nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.msg)
			if err != nil {
				t.Fatal(err)
			}
			var ips []string
			for _, ip := range got.Addrs {
				ips = append(ips, ip.String())
			}
			if got.Name != "api.example.com" || !slices.Equal(ips, tc.want) || got.TTL != tc.ttl {
				t.Errorf("got %+v", got)
			}
		})
	}
	query := reply(t, 0, "api.example.com.")
	query[2] &^= 0x80
	if _, err := Parse(query); err == nil {
		t.Error("a query was accepted as a reply")
	}
}

func TestMap(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	m := New(time.Minute, 2)
	m.Add(Answer{"b.example", []netip.Addr{ip}, time.Minute}, now)
	m.Add(Answer{"a.example", []netip.Addr{ip}, time.Second}, now)
	if got := m.Names(netip.MustParseAddr("::ffff:192.0.2.1"), now); !slices.Equal(got, []string{"a.example", "b.example"}) {
		t.Errorf("both names expected, got %v", got)
	}
	if got := m.Names(ip, now.Add(90*time.Second)); !slices.Equal(got, []string{"b.example"}) {
		t.Errorf("a.example should have expired, got %v", got)
	}
	m.Add(Answer{"b.example", []netip.Addr{ip}, 0}, now)
	if got := m.Names(ip, now.Add(90*time.Second)); len(got) != 1 {
		t.Error("a shorter TTL cut an earlier answer short")
	}
	if got := m.Names(ip, now.Add(2*time.Minute)); got != nil {
		t.Errorf("everything should have expired, got %v", got)
	}
}

func TestMapIsBounded(t *testing.T) {
	m := New(0, 10)
	for i := range 200 {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		m.Add(Answer{"x.example", []netip.Addr{ip}, time.Duration(i+1) * time.Second}, now)
		m.Add(Answer{fmt.Sprintf("n%d.example", i), []netip.Addr{netip.MustParseAddr("198.51.100.1")}, time.Hour}, now)
	}
	if len(m.names) > 10 || len(m.names[netip.MustParseAddr("198.51.100.1")]) > maxNames {
		t.Errorf("the map grew to %d addresses", len(m.names))
	}
	if m.Names(netip.AddrFrom4([4]byte{192, 0, 2, 199}), now) == nil {
		t.Error("the newest address was dropped")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(reply(f, 0, "api.example.com.", cname("api.example.com.", "x.cdn.net.", 5), a("x.cdn.net.", "192.0.2.1", 300)))
	f.Fuzz(func(t *testing.T, b []byte) {
		if a, err := Parse(b); err == nil {
			New(0, 4).Add(a, now)
		}
	})
}
