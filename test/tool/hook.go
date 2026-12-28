package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

// hookMain receives webhooks and prints them. It refuses the first delivery of every
// event, so that a test sees that the sender tries again. It also plays the collector
// of logs.
func hookMain() {
	var mu sync.Mutex
	seen := map[string]int{}
	check(http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			return
		}
		if r.URL.Path != "/" { // events for a log collector, and alerts
			b, err := json.Marshal(map[string]string{"method": r.Method, "path": r.URL.Path, "body": string(body), "authorization": r.Header.Get("Authorization"),
				"id": r.Header.Get("webhook-id"), "timestamp": r.Header.Get("webhook-timestamp"), "signature": r.Header.Get("webhook-signature")})
			check(err)
			fmt.Println(string(b))
			return
		}
		id := r.Header.Get("webhook-id")
		mu.Lock()
		defer mu.Unlock()
		seen[id]++
		b, err := json.Marshal(map[string]any{"id": id, "timestamp": r.Header.Get("webhook-timestamp"), "signature": r.Header.Get("webhook-signature"), "try": seen[id], "body": string(body)})
		check(err)
		fmt.Println(string(b))
		if seen[id] == 1 {
			w.WriteHeader(http.StatusInternalServerError)
		}
	})))
}

// bcryptMain prints the hash of the password on its input, for the identity provider.
func bcryptMain() {
	pw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<10))
	check(err)
	h, err := bcrypt.GenerateFromPassword([]byte(strings.TrimSpace(string(pw))), bcrypt.DefaultCost)
	check(err)
	fmt.Println(string(h))
}
