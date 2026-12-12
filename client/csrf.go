package client

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// OriginPolicy lists the origins that may send a state-changing request.
type OriginPolicy struct {
	// Origins are exact origins, such as "https://chains.keyforge.cards".
	Origins []string
	// Dev also allows http://localhost and http://127.0.0.1 on any port.
	Dev bool
}

// Allows reports whether an origin is in the policy. It compares the whole
// origin: scheme, host and port.
func (p OriginPolicy) Allows(origin string) bool {
	if origin == "" || origin == "null" {
		return false
	}

	if slices.Contains(p.Origins, origin) {
		return true
	}

	if !p.Dev {
		return false
	}

	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.Path != "" || u.User != nil {
		return false
	}

	return isLocalHost(u.Host)
}

// safeMethod reports whether a method changes no state.
func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// RequestOrigin returns the origin of a request: the Origin header, or the
// origin of the Referer header. It returns "" if there is none.
func RequestOrigin(r *http.Request) string {
	if o := r.Header.Get("Origin"); o != "" {
		return o
	}

	ref, err := url.Parse(r.Header.Get("Referer"))
	if err != nil || ref.Scheme == "" || ref.Host == "" {
		return ""
	}

	return ref.Scheme + "://" + ref.Host
}

// BearerToken returns the token of an Authorization: Bearer header, or "".
func BearerToken(r *http.Request) string {
	const prefix = "Bearer "

	h := r.Header.Get("Authorization")
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}

	return strings.TrimSpace(h[len(prefix):])
}

// bearerOnly reports whether a request has a Bearer token and no session
// cookie. A browser never sends such a header on its own, so a forged
// cross-origin request cannot carry it.
func bearerOnly(r *http.Request) bool {
	if BearerToken(r) == "" {
		return false
	}

	_, err := r.Cookie(CookieName)

	return err != nil
}

// CrossOrigin returns middleware that refuses a state-changing request
// (not GET, HEAD or OPTIONS) from another origin, with 403. It works with
// SameSite=Lax cookies: Lax stops a cross-site POST from carrying the
// cookie, and this check stops a POST from another keyforge.cards site or
// an attacker page that the browser does not mark.
//
// A request passes when Sec-Fetch-Site is "same-origin", or when its
// Origin (or, without Origin, its Referer) is in the policy, or when it
// has a Bearer token and no session cookie. A request with none of these
// fails.
func CrossOrigin(p OriginPolicy) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if safeMethod(r.Method) || r.Header.Get("Sec-Fetch-Site") == "same-origin" ||
				p.Allows(RequestOrigin(r)) || bearerOnly(r) {
				next.ServeHTTP(w, r)

				return
			}

			http.Error(w, "cross-origin request refused", http.StatusForbidden)
		})
	}
}

// VersionHandler serves the deployed version as JSON, for the status panel
// of the admin hub: {"version": "v1.2.3"}.
func VersionHandler(version string) http.Handler {
	body, _ := json.Marshal(map[string]string{"version": version})

	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(body)
	})
}
