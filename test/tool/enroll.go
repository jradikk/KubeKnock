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
	check(fs.Parse(args))
	c.Role = agentv1.Role(agentv1.Role_value[*role])
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, until, err := link.NewCredentials(c).Connect(ctx)
	out := map[string]any{"enrolled": err == nil, "until": until}
	if err != nil {
		out["error"] = err.Error()
	} else {
		conn.Close()
	}
	check(json.NewEncoder(os.Stdout).Encode(out))
}
