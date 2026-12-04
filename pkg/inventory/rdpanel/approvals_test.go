package rdpanel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTargetsSHA256(t *testing.T) {
	sum := sha256.Sum256([]byte("100\n200"))
	if got := TargetsSHA256([]string{"200", "100", "200"}); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("got %s", got)
	}
	empty := sha256.Sum256(nil)
	if TargetsSHA256(nil) != hex.EncodeToString(empty[:]) {
		t.Fatal("empty set")
	}
}

func TestApprovalsAPI(t *testing.T) {
	var created map[string]any
	var audit struct {
		Records []map[string]any `json:"records"`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/admin/approvals", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer rdp_x" {
			w.WriteHeader(401)
			return
		}
		json.NewDecoder(r.Body).Decode(&created)
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"id": "apr_1", "status": "pending", "url": "/approvals?approval=apr_1",
			"requester": map[string]any{"id": 7, "name": "agent"}, "expires_at": time.Now().Add(time.Hour)})
	})
	mux.HandleFunc("POST /api/v1/admin/approvals/apr_1/consume", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		json.NewDecoder(r.Body).Decode(&b)
		if b["args_sha256"] != strings.Repeat("a", 64) {
			w.WriteHeader(422)
			w.Write([]byte(`{"error":{"code":"approval_mismatch","message":"hashes differ"}}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": "apr_1", "status": "consumed",
			"requester": map[string]any{"id": 7, "name": "agent"}, "decided_by": map[string]any{"id": 1, "name": "anna"}})
	})
	mux.HandleFunc("POST /api/v1/admin/audit/external", func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&audit)
		if len(audit.Records) > 1 {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(429)
			return
		}
		json.NewEncoder(w).Encode(map[string]int{"accepted": 1, "duplicates": 0})
	})
	mux.HandleFunc("GET /api/v1/admin/auth/me", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"user":{"username":"agent","role":"user","is_service":true},"api_token_scope":"connect"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p, err := New(srv.URL, "rdp_x", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	a, err := p.CreateApproval(ctx, ApprovalRequest{Summary: "exec: whoami", Level: "runbook:clean-temp-and-more",
		Targets: []string{"200", "100"}, ArgsSHA256: strings.Repeat("a", 64), TTLSeconds: 600, Actor: "claude-code"})
	if err != nil || a.ID != "apr_1" || a.URL == "" {
		t.Fatalf("create: %v %+v", err, a)
	}
	if created["targets_sha256"] != TargetsSHA256([]string{"100", "200"}) || created["actor"] != "claude-code" || created["ttl_seconds"].(float64) != 600 {
		t.Fatalf("body %v", created)
	}

	if _, err := p.ConsumeApproval(ctx, "apr_1", strings.Repeat("b", 64), "x"); !IsCode(err, CodeApprovalMismatch) {
		t.Fatalf("mismatch: %v", err)
	}
	got, err := p.ConsumeApproval(ctx, "apr_1", strings.Repeat("a", 64), "x")
	if err != nil || got.DecidedByName() != "anna" || got.SelfDecided() {
		t.Fatalf("consume: %v %+v", err, got)
	}

	n, _, err := p.PostAudit(ctx, []json.RawMessage{json.RawMessage(`{"event_id":"e1","time":"2026-12-04T00:00:00Z","tool":"x"}`)})
	if err != nil || n != 1 || audit.Records[0]["event_id"] != "e1" {
		t.Fatalf("audit: %v %d", err, n)
	}
	_, _, err = p.PostAudit(ctx, []json.RawMessage{json.RawMessage(`{}`), json.RawMessage(`{}`)})
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 429 || se.RetryAfter != 7*time.Second {
		t.Fatalf("429: %v", err)
	}

	me, err := p.Me(ctx)
	if err != nil || !me.IsService {
		t.Fatalf("me: %v %+v", err, me)
	}
}
