package main

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"time"

	agentv1 "kubeknock/internal/gen/agent/v1"
	"kubeknock/internal/link"
)

// enrollMain asks the server for a certificate, as an attacker with a pod and a
// ServiceAccount token would.
func enrollMain(args []string) {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	c := link.Config{Now: time.Now}
	fs.StringVar(&c.Address, "server", "", "host:port")
	fs.StringVar(&c.CAFile, "ca-file", "", "root certificates")
	fs.StringVar(&c.TokenFile, "token-file", "", "ServiceAccount token")
	fs.StringVar(&c.Cluster, "cluster", "", "name of the cluster")
	role := fs.String("role", "ROLE_NODE_AGENT", "role to ask for")
	sync := fs.Duration("sync", 0, "how long to ask for rules after that")
	check(fs.Parse(args))
	c.Role = agentv1.Role(agentv1.Role_value[*role])
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	creds := link.NewCredentials(c)
	conn, until, err := creds.Connect(ctx)
	out := map[string]any{"enrolled": err == nil, "until": until}
	if err != nil {
		out["error"] = err.Error()
	} else {
		conn.Close()
		if *sync > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), *sync)
			defer cancel()
			s := &link.Syncer{Creds: creds, Interval: time.Second, Status: func() *agentv1.AgentStatus { return &agentv1.AgentStatus{} }, Connected: func(bool) {},
				Apply: func(s *link.Snapshot) {
					names := []string{}
					for i := range s.Policy.Rules {
						names = append(names, s.Policy.Rules[i].Name)
					}
					out["rules"], out["pods"], out["peers"] = names, s.Pods, len(s.Peers)
					out["self"] = ""
					if s.Self != nil {
						out["self"] = s.Self.Name
					}
				}}
			s.Run(ctx)
		}
	}
	check(json.NewEncoder(os.Stdout).Encode(out))
}
