package httpauth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

func TestTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "http.tokens")
	toks, err := Open(path)
	if err != nil || toks.Len() != 0 {
		t.Fatal(err)
	}
	tok, err := toks.Add("alice")
	if err != nil || !strings.HasPrefix(tok, Prefix) {
		t.Fatal(tok, err)
	}
	if _, err := toks.Add("alice"); err == nil {
		t.Error("duplicate name")
	}
	again, _ := Open(path)
	if n, ok := again.Name(tok); !ok || n != "alice" {
		t.Fatalf("reloaded: %q %v", n, ok)
	}
	if _, ok := again.Name(tok + "x"); ok {
		t.Error("wrong token accepted")
	}

	h := toks.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, auth.TokenInfoFromContext(r.Context()).UserID)
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	get := func(tok string) (int, string) {
		req, _ := http.NewRequest("GET", srv.URL, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get(tok); code != 200 || body != "alice" {
		t.Fatalf("good token: %d %q", code, body)
	}
	if code, _ := get(""); code != 401 {
		t.Errorf("no token: %d", code)
	}
	if err := toks.Remove("alice"); err != nil {
		t.Fatal(err)
	}
	if code, _ := get(tok); code != 401 {
		t.Errorf("removed token: %d", code)
	}
}
