// Command integration shows how another platform can use KubeKnock. It needs nothing
// from the KubeKnock source: only the public API, the user's own token and the signed
// webhooks. See docs/integration.md.
//
//	integration pending              list what waits for a decision, one JSON object per line
//	integration approve ID PERIOD    allow the connection for a time, for example 3600s
//	integration deny ID              deny it for good
//	integration serve ADDRESS        receive webhooks and print the verified ones
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type client struct {
	base  string // https://kubeknock.example.com
	token string // the ID token of the person who acts, never one of the platform
	http  *http.Client
}

func newClient() (*client, error) {
	c := &client{base: strings.TrimSuffix(os.Getenv("KUBEKNOCK_URL"), "/"), http: &http.Client{Timeout: 15 * time.Second}}
	token, err := os.ReadFile(os.Getenv("USER_TOKEN_FILE"))
	if err != nil {
		return nil, fmt.Errorf("USER_TOKEN_FILE: %w", err)
	}
	c.token = strings.TrimSpace(string(token))
	if f := os.Getenv("KUBEKNOCK_CA_FILE"); f != "" { // only for a private root certificate
		pem, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("KUBEKNOCK_CA_FILE has no certificate")
		}
		c.http.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	}
	return c, nil
}

func (c *client) call(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequest(method, c.base+"/api/v1/"+path, body)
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
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Message string }
		_ = json.Unmarshal(b, &e)
		return fmt.Errorf("%s: %s", resp.Status, e.Message)
	}
	return json.Unmarshal(b, out)
}

func (c *client) pending() error {
	var out struct{ Requests []json.RawMessage }
	if err := c.call("GET", "requests?limit=1000", nil, &out); err != nil {
		return err
	}
	for _, r := range out.Requests {
		fmt.Println(string(r))
	}
	return nil
}

func (c *client) decide(id string, decision map[string]any) error {
	var out struct{ Request struct{ State string } }
	if err := c.call("POST", "requests/"+url.PathEscape(id)+"/decide", decision, &out); err != nil {
		return err
	}
	fmt.Println(out.Request.State)
	return nil
}

const tolerance = 5 * time.Minute

func sign(secret []byte, id, timestamp string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	fmt.Fprintf(m, "%s.%s.%s", id, timestamp, body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// verify checks a webhook as https://www.standardwebhooks.com describes.
func verify(secret []byte, h http.Header, body []byte, now time.Time) error {
	id, ts := h.Get("webhook-id"), h.Get("webhook-timestamp")
	n, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || now.Sub(time.Unix(n, 0)).Abs() > tolerance {
		return errors.New("the timestamp is missing or too old")
	}
	want := []byte(sign(secret, id, ts, body))
	for _, s := range strings.Fields(h.Get("webhook-signature")) { // several while a secret is replaced
		if hmac.Equal([]byte(s), want) {
			return nil
		}
	}
	return errors.New("the signature is wrong")
}

func serve(addr string) error {
	secret, err := os.ReadFile(os.Getenv("WEBHOOK_SECRET_FILE"))
	if err != nil {
		return fmt.Errorf("WEBHOOK_SECRET_FILE: %w", err)
	}
	seen := map[string]bool{} // KubeKnock may send an event twice, with the same ID
	events := make(chan [2]string)
	go func() {
		for e := range events {
			if !seen[e[0]] {
				seen[e[0]] = true
				fmt.Println(e[1])
			}
		}
	}()
	s := &http.Server{Addr: addr, ReadTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err == nil {
			err = verify(secret, r.Header, body, time.Now())
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		events <- [2]string{r.Header.Get("webhook-id"), string(body)}
	})}
	return s.ListenAndServe()
}

func run(args []string) error {
	if len(args) == 2 && args[0] == "serve" {
		return serve(args[1])
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	switch {
	case len(args) == 1 && args[0] == "pending":
		return c.pending()
	case len(args) == 3 && args[0] == "approve":
		return c.decide(args[1], map[string]any{"action": "ACTION_ALLOW", "period": args[2], "comment": "from the sample client"})
	case len(args) == 2 && args[0] == "deny":
		return c.decide(args[1], map[string]any{"action": "ACTION_DENY", "always": true, "comment": "from the sample client"})
	}
	return errors.New("usage: integration pending | approve ID PERIOD | deny ID | serve ADDRESS")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
