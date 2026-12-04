// Package httpauth keeps the access tokens of rdmcp's HTTP mode.
//
// The tokens file holds one "name sha256-hex" pair per line; the tokens
// themselves are shown once, when made, and never stored. The name of the
// token a request carried becomes the actor in the audit journal.
package httpauth

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

// Prefix starts every token, so leaked ones are easy to spot.
const Prefix = "rdmcp_"

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)

// Tokens is a tokens file, reread when it changes.
type Tokens struct {
	path string

	mu    sync.Mutex
	mod   time.Time
	names map[string]string // sha256 hex → name
}

// Open reads the tokens file at path (a missing file has no tokens).
func Open(path string) (*Tokens, error) {
	t := &Tokens{path: path}
	if err := t.reload(); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *Tokens) reload() error {
	st, err := os.Stat(t.path)
	if errors.Is(err, os.ErrNotExist) {
		t.names, t.mod = map[string]string{}, time.Time{}
		return nil
	}
	if err != nil {
		return err
	}
	if t.names != nil && st.ModTime().Equal(t.mod) {
		return nil
	}
	f, err := os.Open(t.path)
	if err != nil {
		return err
	}
	defer f.Close()
	names := map[string]string{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 || !nameRE.MatchString(parts[0]) || len(parts[1]) != 64 {
			return fmt.Errorf("%s:%d: want \"name sha256\"", t.path, n)
		}
		names[strings.ToLower(parts[1])] = parts[0]
	}
	if err := sc.Err(); err != nil {
		return err
	}
	t.names, t.mod = names, st.ModTime()
	return nil
}

// Len is the number of tokens.
func (t *Tokens) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = t.reload()
	return len(t.names)
}

// Name returns the name of a token; false when it is not known.
func (t *Tokens) Name(token string) (string, bool) {
	if !strings.HasPrefix(token, Prefix) {
		return "", false
	}
	sum := sha256.Sum256([]byte(token))
	h := hex.EncodeToString(sum[:])
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.reload(); err != nil {
		return "", false
	}
	for k, name := range t.names {
		if subtle.ConstantTimeCompare([]byte(k), []byte(h)) == 1 {
			return name, true
		}
	}
	return "", false
}

// Add makes a token for name, records its hash and returns the token.
func (t *Tokens) Add(name string) (string, error) {
	if !nameRE.MatchString(name) {
		return "", fmt.Errorf("name %q: letters, digits and _.@- only", name)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.reload(); err != nil {
		return "", err
	}
	for _, n := range t.names {
		if n == name {
			return "", fmt.Errorf("a token named %q exists; remove it first", name)
		}
	}
	tok := Prefix + rand.Text()
	sum := sha256.Sum256([]byte(tok))
	f, err := os.OpenFile(t.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := fmt.Fprintf(f, "%s %s\n", name, hex.EncodeToString(sum[:])); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	t.names = nil
	return tok, t.reload()
}

// Remove deletes the token named name.
func (t *Tokens) Remove(name string) error {
	b, err := os.ReadFile(t.path)
	if err != nil {
		return err
	}
	var keep []string
	found := false
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == name {
			found = true
			continue
		}
		if strings.TrimSpace(line) != "" {
			keep = append(keep, line)
		}
	}
	if !found {
		return fmt.Errorf("no token named %q", name)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := os.WriteFile(t.path, []byte(strings.Join(keep, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	t.names = nil
	return t.reload()
}

// Middleware lets through requests that carry a known token; the token's
// name is the request's TokenInfo.UserID.
func (t *Tokens) Middleware() func(http.Handler) http.Handler {
	verify := func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		name, ok := t.Name(token)
		if !ok {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{UserID: name}, nil
	}
	return auth.RequireBearerToken(verify, &auth.RequireBearerTokenOptions{AllowMissingExpiration: true})
}
