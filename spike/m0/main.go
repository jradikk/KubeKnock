// Command m0 is the throwaway spike for milestone M0. It is not product code.
package main

import (
	"fmt"
	"os"
)

func main() {
	if os.Getenv("CNI_COMMAND") != "" {
		cniMain()
		return
	}
	cmds := map[string]func([]string){"agent": agentMain, "ctl": ctlMain, "connect": connectMain,
		"stream": streamMain, "serve": serveMain, "bench": benchMain, "libtest": libtestMain, "rawsend": rawsendMain}
	if len(os.Args) < 2 || cmds[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: m0 agent|ctl|connect|stream|serve|bench|libtest")
		os.Exit(2)
	}
	cmds[os.Args[1]](os.Args[2:])
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
