// Command kubeknock is the command line client. It uses only the public API.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/product"
)

const usage = `usage: %[1]s <command> [flags]

  requests [-cluster C] [-state pending|allowed|denied|dismissed]
  approve  [-always | -for 1h] [-both-sides] [-comment TEXT] ID
  deny     [-always | -for 1h] [-both-sides] [-comment TEXT] ID
  dismiss  [-comment TEXT] ID
  rules    [-cluster C]
  export   [-cluster C]                    rules and modes as YAML
  import   [-dry-run] [-comment TEXT] FILE  "-" reads the standard input
  clusters
  register -name C -issuer URL -jwks FILE [-namespace N] [-agent SA] [-controller SA]
  agents   -cluster C
  whoami
  grants
  grant    -role viewer|approver|editor|admin (-user U | -group G) [-cluster C [-namespace N]]
  revoke   (-user U | -group G) [-cluster C [-namespace N]]
  version

Settings come from the environment:
  %[2]s_SERVER      https://host:port of the API
  %[2]s_TOKEN_FILE  file with the access token, or %[2]s_TOKEN
  %[2]s_CA_FILE     root certificates, if the system does not know them
`

type client struct {
	base, token string
	http        *http.Client
	out         io.Writer
}

func env(name string) string { return os.Getenv(strings.ToUpper(product.Slug()) + "_" + name) }

func newClient(out io.Writer) (*client, error) {
	c := &client{base: strings.TrimSuffix(env("SERVER"), "/"), token: env("TOKEN"), out: out, http: &http.Client{Timeout: 30 * time.Second,
		// A redirect could take the token to another server.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("the server redirects; use its final address")
		}}}
	if u, err := url.Parse(c.base); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("set %s_SERVER to the address of the API, for example https://kubeknock.example.com", strings.ToUpper(product.Slug()))
	}
	if f := env("TOKEN_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		c.token = strings.TrimSpace(string(b))
	}
	if c.token == "" {
		return nil, fmt.Errorf("set %s_TOKEN_FILE", strings.ToUpper(product.Slug()))
	}
	if f := env("CA_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		p := x509.NewCertPool()
		if !p.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("%s has no certificate", f)
		}
		c.http.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p, MinVersion: tls.VersionTLS12}, Proxy: http.ProxyFromEnvironment}
	}
	return c, nil
}

func (c *client) call(ctx context.Context, method, path string, q url.Values, in, out proto.Message) error {
	var body io.Reader
	if in != nil {
		b, err := protojson.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	u := c.base + "/api/v1/" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	r, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	r.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Message string }
		if json.Unmarshal(b, &e) != nil || e.Message == "" {
			e.Message = "unexpected answer"
		}
		return fmt.Errorf("%s (HTTP %d)", e.Message, resp.StatusCode)
	}
	return protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(b, out)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf(usage, product.Slug(), strings.ToUpper(product.Slug()))
	}
	name := args[0]
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	var (
		cluster, state, comment            string
		always, both, dry                  bool
		period                             time.Duration
		cname, issuer, jwks, ns, agent, cs string
		role, user, group                  string
	)
	add := func(names ...string) {
		for _, n := range names {
			switch n {
			case "cluster":
				fs.StringVar(&cluster, n, "", "name of the cluster")
			case "comment":
				fs.StringVar(&comment, n, "", "reason, for the history")
			}
		}
	}
	operands := 0
	switch name {
	case "requests":
		add("cluster")
		fs.StringVar(&state, "state", "pending", "pending, allowed, denied or dismissed")
	case "approve", "deny":
		add("comment")
		fs.BoolVar(&always, "always", false, "the rule never ends")
		fs.DurationVar(&period, "for", 0, "how long the rule applies (default 1h)")
		fs.BoolVar(&both, "both-sides", false, "also make the rule for the workload on the other side")
		operands = 1
	case "dismiss":
		add("comment")
		operands = 1
	case "import":
		add("comment")
		fs.BoolVar(&dry, "dry-run", false, "only show what would happen")
		operands = 1
	case "rules", "export", "agents":
		add("cluster")
	case "register":
		add("comment")
		fs.StringVar(&cname, "name", "", "name of the cluster")
		fs.StringVar(&issuer, "issuer", "", "issuer of its ServiceAccount tokens")
		fs.StringVar(&jwks, "jwks", "", "file with its public keys, from kubectl get --raw /openid/v1/jwks")
		fs.StringVar(&ns, "namespace", product.Slug(), "namespace of the agents")
		fs.StringVar(&agent, "agent", product.Slug()+"-agent", "ServiceAccount of the agents")
		fs.StringVar(&cs, "controller", product.Slug()+"-agent-controller", "ServiceAccount of the controller")
	case "grant", "revoke":
		add("cluster", "comment")
		fs.StringVar(&user, "user", "", "name of the user")
		fs.StringVar(&group, "group", "", "name of the group")
		fs.StringVar(&ns, "namespace", "", "only this namespace of the cluster")
		if name == "grant" {
			fs.StringVar(&role, "role", "", "viewer, approver, editor or admin")
		}
	case "clusters", "whoami", "grants":
	case "version":
		fmt.Fprintln(out, product.Name, product.Version)
		return nil
	default:
		return fmt.Errorf(usage, product.Slug(), strings.ToUpper(product.Slug()))
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != operands {
		return fmt.Errorf("%s takes %d arguments after its flags, got %d", name, operands, fs.NArg())
	}
	c, err := newClient(out)
	if err != nil {
		return err
	}
	q := url.Values{}
	if cluster != "" {
		q.Set("cluster", cluster)
	}
	switch name {
	case "requests":
		return c.requests(ctx, q, state)
	case "approve", "deny":
		d := &apiv1.DecideRequestRequest{Action: apiv1.Action_ACTION_ALLOW, Always: always, BothSides: both, Comment: comment}
		if name == "deny" {
			d.Action = apiv1.Action_ACTION_DENY
		}
		if period != 0 {
			d.Period = durationpb.New(period)
		}
		return c.decide(ctx, fs.Arg(0), d)
	case "dismiss":
		id, err := c.find(ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		if err := c.call(ctx, "POST", "requests/"+id+"/dismiss", nil, &apiv1.DismissRequestRequest{Comment: comment}, &apiv1.ApprovalRequest{}); err != nil {
			return err
		}
		fmt.Fprintln(out, "dismissed; the next attempt opens it again")
		return nil
	case "import":
		return c.importFile(ctx, fs.Arg(0), stdin, dry, comment)
	case "export":
		r := &apiv1.ExportRulesResponse{}
		if err := c.call(ctx, "GET", "export", q, nil, r); err != nil {
			return err
		}
		_, err := io.WriteString(out, r.Content)
		return err
	case "rules":
		return c.rules(ctx, q)
	case "clusters":
		r := &apiv1.ListClustersResponse{}
		if err := c.call(ctx, "GET", "clusters", nil, nil, r); err != nil {
			return err
		}
		return c.table("NAME\tISSUER\tNAMESPACE", func(row func(...any)) {
			for _, x := range r.Clusters {
				row(x.Name, x.Issuer, x.AgentNamespace)
			}
		})
	case "agents":
		if cluster == "" {
			return errors.New("-cluster is required")
		}
		r := &apiv1.ListAgentsResponse{}
		if err := c.call(ctx, "GET", "clusters/"+url.PathEscape(cluster)+"/agents", nil, nil, r); err != nil {
			return err
		}
		return c.table("IDENTITY\tVERSION\tPROTECTED\tFAILED\tLAST SEEN", func(row func(...any)) {
			for _, a := range r.Agents {
				row(a.Identity, a.Version, a.PodsProtected, a.PodsFailed, ago(a.LastSeen.AsTime()))
			}
		})
	case "whoami":
		r := &apiv1.WhoAmIResponse{}
		if err := c.call(ctx, "GET", "whoami", nil, nil, r); err != nil {
			return err
		}
		fmt.Fprintln(out, clean(r.Name))
		return c.grants(r.Grants)
	case "grants":
		r := &apiv1.ListGrantsResponse{}
		if err := c.call(ctx, "GET", "grants", nil, nil, r); err != nil {
			return err
		}
		return c.grants(r.Grants)
	case "grant", "revoke":
		if (user == "") == (group == "") {
			return errors.New("set either -user or -group")
		}
		g := &apiv1.Grant{User: user, Group: group, Cluster: cluster, Namespace: ns}
		if name == "grant" {
			v, ok := apiv1.Role_value["ROLE_"+strings.ToUpper(role)]
			if !ok || v == 0 {
				return errors.New("-role must be viewer, approver, editor or admin")
			}
			g.Role = apiv1.Role(v)
		}
		if err := c.call(ctx, "PUT", "grants", nil, &apiv1.PutGrantRequest{Grant: g, Comment: comment, Remove: name == "revoke"}, &apiv1.PutGrantResponse{}); err != nil {
			return err
		}
		fmt.Fprintln(out, "done")
	case "register":
		if cname == "" || issuer == "" || jwks == "" {
			return errors.New("-name, -issuer and -jwks are required")
		}
		b, err := os.ReadFile(jwks)
		if err != nil {
			return err
		}
		in := &apiv1.PutClusterRequest{Comment: comment, Cluster: &apiv1.Cluster{Name: cname, Issuer: issuer, Jwks: string(b), AgentNamespace: ns, AgentServiceAccount: agent, ControllerServiceAccount: cs}}
		if err := c.call(ctx, "PUT", "clusters/"+url.PathEscape(cname), nil, in, &apiv1.Cluster{}); err != nil {
			return err
		}
		fmt.Fprintln(out, "registered", cname)
	}
	return nil
}

func (c *client) grants(gs []*apiv1.Grant) error {
	all := func(s string) string {
		if s == "" {
			return "all"
		}
		return s
	}
	return c.table("WHO\tROLE\tCLUSTER\tNAMESPACE", func(row func(...any)) {
		for _, g := range gs {
			who := "you"
			if g.User != "" {
				who = "user " + g.User
			} else if g.Group != "" {
				who = "group " + g.Group
			}
			row(who, lower(g.Role, "ROLE_"), all(g.Cluster), all(g.Namespace))
		}
	})
}

func (c *client) table(head string, fill func(row func(...any))) error {
	w := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, head)
	fill(func(cells ...any) {
		s := make([]string, len(cells))
		for i, x := range cells {
			s[i] = clean(fmt.Sprint(x))
		}
		fmt.Fprintln(w, strings.Join(s, "\t"))
	})
	return w.Flush()
}

// clean removes control characters. Host names come from the network, and an escape
// sequence in one could change what the terminal shows to an approver.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 {
			return '?'
		}
		return r
	}, s)
}

func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(max(d, 0).Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func peerText(p *apiv1.Peer) string {
	switch k := p.GetKind().(type) {
	case *apiv1.Peer_Any:
		return "any"
	case *apiv1.Peer_Workload:
		return k.Workload.GetNamespace() + "/" + k.Workload.GetWorkload().GetKind() + "/" + k.Workload.GetWorkload().GetName()
	case *apiv1.Peer_Service:
		return "service " + k.Service.GetNamespace() + "/" + k.Service.GetName()
	case *apiv1.Peer_Namespace:
		return "namespace " + k.Namespace
	case *apiv1.Peer_Hostname:
		return k.Hostname
	case *apiv1.Peer_Cidr:
		return k.Cidr
	}
	return "(more destinations)"
}

func lower(v fmt.Stringer, prefix string) string {
	return strings.ToLower(strings.TrimPrefix(v.String(), prefix))
}

func (c *client) requests(ctx context.Context, q url.Values, state string) error {
	s, ok := apiv1.RequestState_value["REQUEST_STATE_"+strings.ToUpper(state)]
	if !ok || s == 0 {
		return fmt.Errorf("unknown state %q", state)
	}
	q.Set("state", apiv1.RequestState(s).String())
	q.Set("limit", "1000")
	r := &apiv1.ListRequestsResponse{}
	if err := c.call(ctx, "GET", "requests", q, nil, r); err != nil {
		return err
	}
	return c.table("ID\tCLUSTER\tWORKLOAD\tDIRECTION\tPEER\tPORT\tATTEMPTS\tFIRST\tLAST\tNOTE", func(row func(...any)) {
		for _, x := range r.Requests {
			port, note := fmt.Sprintf("%d/%s", x.Port, lower(x.Protocol, "PROTOCOL_")), ""
			if x.Peer == nil {
				port = "-"
			}
			if x.WorkloadGone {
				note = "workload gone"
			}
			if x.DecidedBy != "" {
				note = strings.TrimSpace(note + " by " + x.DecidedBy)
			}
			row(short(x.Id), x.Cluster, x.Namespace+"/"+x.GetWorkload().GetKind()+"/"+x.GetWorkload().GetName(), lower(x.Direction, "DIRECTION_"), peerText(x.Peer), port, x.Attempts, ago(x.FirstSeen.AsTime()), ago(x.LastSeen.AsTime()), note)
		}
	})
}

func short(id string) string { return id[:min(8, len(id))] }

// find accepts the beginning of an ID, as the table shows it, if it is unique.
func (c *client) find(ctx context.Context, id string) (string, error) {
	if len(id) >= 36 {
		return url.PathEscape(id), nil
	}
	r := &apiv1.ListRequestsResponse{}
	if err := c.call(ctx, "GET", "requests", url.Values{"limit": {"1000"}}, nil, r); err != nil {
		return "", err
	}
	var found []string
	for _, x := range r.Requests {
		if len(id) >= 4 && strings.HasPrefix(x.Id, id) {
			found = append(found, x.Id)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("%d pending requests start with %q; give at least 4 characters, or the whole ID", len(found), id)
	}
	return found[0], nil
}

func (c *client) decide(ctx context.Context, id string, d *apiv1.DecideRequestRequest) error {
	id, err := c.find(ctx, id)
	if err != nil {
		return err
	}
	r := &apiv1.DecideRequestResponse{}
	if err := c.call(ctx, "POST", "requests/"+id+"/decide", nil, d, r); err != nil {
		return err
	}
	for _, x := range r.Rules {
		until := "for ever"
		if x.ExpiresAt != nil {
			until = "until " + x.ExpiresAt.AsTime().Local().Format(time.DateTime)
		}
		w := x.GetScope().GetWorkload()
		fmt.Fprintln(c.out, clean(fmt.Sprintf("%s: %s %s/%s/%s %s %s, %s", x.Name, lower(x.Action, "ACTION_"), x.GetScope().GetNamespace(), w.GetKind(), w.GetName(), lower(x.Direction, "DIRECTION_"), peerText(x.Peer), until)))
	}
	return nil
}

func (c *client) rules(ctx context.Context, q url.Values) error {
	r := &apiv1.ListRulesResponse{}
	if err := c.call(ctx, "GET", "rules", q, nil, r); err != nil {
		return err
	}
	return c.table("NAME\tCLUSTER\tSCOPE\tDIRECTION\tPEER\tACTION\tEXPIRES\tAUTHOR\tSOURCE", func(row func(...any)) {
		for _, x := range r.Rules {
			scope, exp := x.GetScope().GetNamespace(), "never"
			if w := x.GetScope().GetWorkload(); w != nil {
				scope += "/" + w.Kind + "/" + w.Name
			}
			if scope == "" {
				scope = "*"
			}
			if x.ExpiresAt != nil {
				exp = x.ExpiresAt.AsTime().Local().Format(time.DateTime)
			}
			row(x.Name, x.GetScope().GetCluster(), scope, lower(x.Direction, "DIRECTION_"), peerText(x.Peer), lower(x.Action, "ACTION_"), exp, x.Author, x.Source)
		}
	})
}

func (c *client) importFile(ctx context.Context, name string, stdin io.Reader, dry bool, comment string) error {
	var b []byte
	var err error
	if name == "-" {
		b, err = io.ReadAll(io.LimitReader(stdin, 4<<20))
	} else {
		b, err = os.ReadFile(name)
	}
	if err != nil {
		return err
	}
	r := &apiv1.ImportRulesResponse{}
	if err := c.call(ctx, "POST", "import", nil, &apiv1.ImportRulesRequest{Content: string(b), DryRun: dry, Comment: comment}, r); err != nil {
		return err
	}
	for what, l := range map[string][]string{"created": r.Created, "updated": r.Updated} {
		for _, x := range l {
			fmt.Fprintln(c.out, what, clean(x))
		}
	}
	fmt.Fprintf(c.out, "%d created, %d updated, %d unchanged, %d modes, %d exemptions\n", len(r.Created), len(r.Updated), r.Unchanged, r.Modes, r.Exemptions)
	if dry {
		fmt.Fprintln(c.out, "nothing was changed (dry run)")
	}
	return nil
}
