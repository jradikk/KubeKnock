package main

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"

	florian "github.com/florianl/go-nfqueue/v2"

	"kubeknock/internal/nfq"
)

// libtest runs in a scratch namespace. A connection starts with conntrack mark
// 0x111, the value Istio ambient uses. Each client then sets KubeKnock's allow bits.
func libtestMain([]string) {
	sh := func(c string) string {
		out, err := exec.Command("sh", "-c", c).CombinedOutput()
		if err != nil {
			fmt.Println("command failed:", c, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	sh("ip link set lo up")
	l, err := net.Listen("tcp", "127.0.0.1:9000")
	check(err)
	go func() {
		for {
			if _, err := l.Accept(); err != nil {
				return
			}
		}
	}()
	run := func(name string) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:9000", 2*time.Second)
		check(err)
		fmt.Printf("%s\n  conntrack: %s\n", name, sh("conntrack -L -p tcp --orig-port-src "+fmt.Sprint(c.LocalAddr().(*net.TCPAddr).Port)+" 2>/dev/null"))
		c.Close()
	}
	fmt.Println(sh(`nft -f - <<EOF
table inet t {
  chain a {
    type filter hook output priority -145;
    ct state new ct mark set 0x111
  }
  chain o {
    type filter hook output priority -140;
    ct state new meta l4proto tcp queue num 5
  }
}
EOF`))

	nf, err := florian.Open(&florian.Config{NfQueue: 5, MaxPacketLen: 128, MaxQueueLen: 16, Copymode: florian.NfQnlCopyPacket, Flags: florian.NfQaCfgFlagConntrack})
	check(err)
	ctx, cancel := context.WithCancel(context.Background())
	check(nf.RegisterWithErrorFunc(ctx, func(a florian.Attribute) int {
		nf.SetVerdictWithOption(*a.PacketID, florian.NfAccept, florian.WithConnMark(allow))
		return 0
	}, func(error) int { return 0 }))
	run("florianl/go-nfqueue v2.1.0, WithConnMark(0x10000000)")
	cancel()
	nf.Close()

	q, err := nfq.Open(0, nfq.Config{Queue: 5, MaxLen: 16, CopyRange: 128, Flags: nfq.FlagConntrack})
	check(err)
	go q.Run(func(p *nfq.Packet) { q.SetVerdict(p.Queue, p.ID, nfq.Accept, allow, mask) }, func(err error) { fmt.Println(err) })
	run("internal/nfq, mark 0x10000000 with CTA_MARK_MASK 0x30000000")
	q.Close()
}
