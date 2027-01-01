package client

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"slices"
	"time"
)

// The scopes of the personal tokens. A scope limits what a program can do
// with the token of a user.
const (
	// ScopeTasks gives all the data of the user on tasks.mklv.tech.
	ScopeTasks = "tasks"
	// ScopeTasksAgents gives only the projects on tasks.mklv.tech that the
	// user lets agents see.
	ScopeTasksAgents = "tasks:agents"
)

// The values of a personal token and its trade on the login service.
const (
	// PersonalTokenPrefix starts each personal token, so a secret scanner can
	// find one. 43 characters of the base64url alphabet follow it.
	PersonalTokenPrefix = "mklv_pat_"
	// TokenPath is the path on the login host that trades a personal token
	// for an access token with a scope. It is a refresh token grant of OAuth 2
	// (RFC 6749, section 6).
	TokenPath = "/oauth/token"
)

// TypeScoped is the token type of an access token with a scope. Verify
// refuses it, so the token never counts as a browser session.
const TypeScoped = "scoped+jwt"

// scopedAudience starts the audience of an access token with a scope.
const scopedAudience = "scoped:"

// Scope is one scope of a personal token.
type Scope struct {
	Name string
	// Domain is the only domain whose login host makes and trades a token
	// with the scope, and whose sites accept it.
	Domain Domain
	// Role is the site role that the user must have at each trade.
	Role string
}

// Scopes lists every scope.
var Scopes = []Scope{
	{Name: ScopeTasksAgents, Domain: MklvTech, Role: RoleTasksUser},
	{Name: ScopeTasks, Domain: MklvTech, Role: RoleTasksUser},
}

// ScopesOf returns the scopes of a domain.
func ScopesOf(d Domain) []Scope {
	return slices.DeleteFunc(slices.Clone(Scopes), func(s Scope) bool { return s.Domain != d })
}

// ScopedClaims is the payload of an access token with a scope. It has no
// session, no admin flag, no sign-in time and no list of roles, so it cannot
// carry the rights of a browser session.
type ScopedClaims struct {
	Issuer string `json:"iss"`
	// Audience is ScopedAudience of the domain.
	Audience string `json:"aud"`
	// Subject is the user ID.
	Subject  string `json:"sub"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
	// Scope is the name of one scope.
	Scope    string `json:"scope"`
	Name     string `json:"name,omitempty"`
	Username string `json:"usr,omitempty"`
}

// ScopedAudience returns the audience of the access tokens with a scope.
func (d Domain) ScopedAudience() string { return scopedAudience + d.Audience() }

// SignScoped makes an access token with a scope. Only the login service uses
// it.
func SignScoped(key ed25519.PrivateKey, kid string, c *ScopedClaims) (string, error) {
	return signAs(key, kid, TypeScoped, c)
}

// VerifyScoped checks an access token with a scope as Verify checks an access
// token of a session. It refuses an access token of a session.
func (v *Verifier) VerifyScoped(ctx context.Context, raw string) (*ScopedClaims, error) {
	payload, err := v.open(ctx, raw, TypeScoped)
	if err != nil {
		return nil, err
	}

	var c ScopedClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, ErrInvalid
	}

	if c.Issuer != v.Issuer || c.Audience != scopedAudience+v.Audience ||
		c.Subject == "" || c.Scope == "" {
		return nil, ErrInvalid
	}

	return &c, v.checkTimes(c.IssuedAt, c.Expires)
}

// RequireScope lets a program with a personal token through, and also a
// signed-in user with the site role of the scopes. Put it inside Middleware,
// on the routes that a program can use. No other route accepts a token with a
// scope: UserFrom gives nil there.
//
// Inside, User.Scope tells what the request can do. It is "" for a browser
// session, which has all the rights of the user. A route that accepts more
// than one scope must check it:
//
//		h := auth.RequireScope(api, client.ScopeTasks, client.ScopeTasksAgents)
//		...
//		onlyAgentProjects := client.UserFrom(r.Context()).Scope == client.ScopeTasksAgents
//
//	  - A token that is not valid or that expired gets 401: trade the personal
//	    token again.
//	  - A token with another scope gets 403.
//	  - A request without a token gets the answers of RequireRole.
//
// A scope of another domain, or a scope that is not in Scopes, lets nobody
// through. A request with a session cookie is a browser request: its
// Authorization header does not count.
func (c *Client) RequireScope(next http.Handler, scopes ...string) http.Handler {
	var (
		allowed = map[string]Scope{}
		roles   []string
	)

	for _, s := range ScopesOf(c.domain) {
		if slices.Contains(scopes, s.Name) {
			allowed[s.Name] = s
			roles = append(roles, s.Role)
		}
	}

	browser := c.RequireRole(next, roles...)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := UserFrom(r.Context())

		if u == nil && bearerOnly(r) {
			var err error
			if u, err = c.scopedUser(r); err != nil {
				refuseToken(w, http.StatusUnauthorized, "invalid_token",
					"the access token is not valid or expired")

				return
			}
		}

		if u == nil || u.Scope == "" {
			browser.ServeHTTP(w, r)

			return
		}

		if _, ok := allowed[u.Scope]; !ok {
			refuseToken(w, http.StatusForbidden, "insufficient_scope",
				"the token does not have the scope for this request")

			return
		}

		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), u)))
	})
}

// scopedUser returns the user of a Bearer access token with a scope of the
// domain.
func (c *Client) scopedUser(r *http.Request) (*User, error) {
	claims, err := c.verifier.VerifyScoped(r.Context(), BearerToken(r))
	if err != nil {
		return nil, err
	}

	for _, s := range ScopesOf(c.domain) {
		if s.Name == claims.Scope {
			return &User{
				ID:       claims.Subject,
				Name:     claims.Name,
				Username: claims.Username,
				Roles:    []string{s.Role},
				Scope:    s.Name,
				Expires:  time.Unix(claims.Expires, 0),
			}, nil
		}
	}

	return nil, ErrInvalid
}

// refuseToken answers a request with a token that does not give access
// (RFC 6750, section 3).
func refuseToken(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("WWW-Authenticate", `Bearer error="`+code+`"`)
	http.Error(w, msg, status)
}
