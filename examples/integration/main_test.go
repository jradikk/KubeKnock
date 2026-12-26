package main

import (
	"net/http"
	"testing"
	"time"
)

func TestVerify(t *testing.T) {
	now := time.Unix(1700000000, 0)
	secret, body := []byte("a-secret-of-24-characters"), []byte(`{"type":"request.created"}`)
	h := http.Header{}
	h.Set("webhook-id", "msg_1")
	h.Set("webhook-timestamp", "1700000000")
	h.Set("webhook-signature", "v1,wrong v1,KJj0qz4bJq0h9Wm1T6gk9pZ0eYw3y0k6b8m1m3m1m3k=")
	if verify(secret, h, body, now) == nil {
		t.Error("accepted a wrong signature")
	}
	h.Set("webhook-signature", "v1,wrong "+sign(secret, "msg_1", "1700000000", body))
	if err := verify(secret, h, body, now); err != nil {
		t.Error(err)
	}
	if verify(secret, h, append(body, ' '), now) == nil {
		t.Error("accepted a changed body")
	}
	if verify(secret, h, body, now.Add(time.Hour)) == nil {
		t.Error("accepted an old message")
	}
}
