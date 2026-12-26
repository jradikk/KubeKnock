package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	"github.com/containernetworking/cni/pkg/types"
	"github.com/containernetworking/cni/pkg/version"
)

type cniConf struct {
	types.NetConf
	Socket string `json:"socket"`
}

// cniMain runs as a chained plugin: it asks the agent to attach, then passes on
// the result of the plugin before it.
func cniMain() {
	add := func(a *skel.CmdArgs) error {
		var c cniConf
		if err := json.Unmarshal(a.StdinData, &c); err != nil {
			return err
		}
		if err := version.ParsePrevResult(&c.NetConf); err != nil {
			return err
		}
		if c.PrevResult == nil {
			return fmt.Errorf("must be chained after another plugin")
		}
		s, err := net.DialTimeout("unix", c.Socket, 5*time.Second)
		if err != nil {
			return err
		}
		defer s.Close()
		s.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintln(s, a.Netns)
		b, _ := io.ReadAll(s)
		if string(b) != "ok" {
			return fmt.Errorf("agent did not attach")
		}
		return types.PrintResult(c.PrevResult, c.CNIVersion)
	}
	none := func(*skel.CmdArgs) error { return nil }
	skel.PluginMainFuncs(skel.CNIFuncs{Add: add, Del: none, Check: none}, version.All, "m0 spike")
}
