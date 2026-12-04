package config

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"
)

// HTTPClient is the client for a source's API. Source.Proxy picks the
// proxy: "" follows HTTPS_PROXY/NO_PROXY, "none" goes direct (a panel on
// an internal network the proxy cannot reach), a URL uses that proxy.
func (s *Source) HTTPClient() (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	switch s.Proxy {
	case "":
	case "none", "direct":
		tr.Proxy = nil
	default:
		u, err := url.Parse(s.Proxy)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("proxy %q: want none, or a URL like http://127.0.0.1:2080", s.Proxy)
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: tr}, nil
}

// ApplyProxyEnv makes the process environment agree with Source.Proxy, for
// HTTP clients rdmcp does not build itself (rdcli fetches address books
// from the panel with its own). It changes only this process's
// environment, and must run before the first HTTP request: Go reads the
// proxy variables once.
func (s *Source) ApplyProxyEnv() error {
	if s == nil || s.Proxy == "" {
		return nil
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return err
	}
	switch s.Proxy {
	case "none", "direct":
		for _, k := range []string{"NO_PROXY", "no_proxy"} {
			v := os.Getenv(k)
			if v != "" {
				v += ","
			}
			if err := os.Setenv(k, v+u.Hostname()); err != nil {
				return err
			}
		}
	default:
		for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
			if err := os.Setenv(k, s.Proxy); err != nil {
				return err
			}
		}
	}
	return nil
}
