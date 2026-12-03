package server

import (
	"net"
	"net/url"
	"slices"
	"strings"
)

// maxReturn is the longest return URL.
const maxReturn = 2048

// Returns is the allowlist of return URLs: https on an exact list of hosts,
// and, in dev, http on localhost with any port. Nothing else matches: no
// wildcard, no other scheme, no user info, no port in production.
type Returns struct {
	Hosts   []string
	Dev     bool
	Default string
}

// Check returns the canonical form of a return URL, and false if it is not
// allowed.
func (p Returns) Check(raw string) (string, bool) {
	if raw == "" || len(raw) > maxReturn || strings.ContainsAny(raw, "\\\t\r\n ") {
		return "", false
	}

	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}

	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" {
		return "", false
	}

	switch {
	case u.Scheme == "https" && u.Port() == "" && slices.Contains(p.Hosts, u.Host):
	case p.Dev && u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return "", false
	}

	// Rebuild the URL from its parts, so the browser reads what was checked.
	out := url.URL{
		Scheme:   u.Scheme,
		Host:     u.Host,
		Path:     u.Path,
		RawPath:  u.RawPath,
		RawQuery: u.RawQuery,
		Fragment: u.Fragment,
	}
	if out.Path == "" {
		out.Path = "/"
	}

	return out.String(), true
}

// Pick returns the checked return URL, or the default.
func (p Returns) Pick(raw string) string {
	if u, ok := p.Check(raw); ok {
		return u
	}

	return p.Default
}

// Origins returns the origins of the allowed hosts, for CORS and the
// cross-origin check.
func (p Returns) Origins() []string {
	out := make([]string, 0, len(p.Hosts))
	for _, h := range p.Hosts {
		out = append(out, "https://"+h)
	}

	return out
}

func isLoopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}

	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}
