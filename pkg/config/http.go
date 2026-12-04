package config

import (
	"fmt"
	"net/http"
	"net/url"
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
