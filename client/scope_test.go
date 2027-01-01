package client

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func scopedClaims(scope string) *ScopedClaims {
	return &ScopedClaims{
		Issuer:   MklvTech.LoginURL(),
		Audience: MklvTech.ScopedAudience(),
		Subject:  "user-1",
		IssuedAt: t0.Unix(),
		Expires:  t0.Add(15 * time.Minute).Unix(),
		Scope:    scope,
		Name:     "Ada",
		Username: "Ada",
	}
}

// sessionClaims are the claims of a browser session of an admin with every
// right on mklv.tech.
func sessionClaims() *Claims {
	c := claims()
	c.Issuer, c.Audience = MklvTech.LoginURL(), MklvTech.Audience()
	c.Admin, c.Roles = true, []string{RoleTasksUser}

	return c
}

func signScoped(t *testing.T, priv ed25519.PrivateKey, c *ScopedClaims) string {
	t.Helper()

	s, err := SignScoped(priv, "k1", c)
	if err != nil {
		t.Fatal(err)
	}

	return s
}

func mklvClient(pub ed25519.PublicKey, now time.Time) *Client {
	return New(Config{
		Domain: MklvTech,
		Keys:   StaticKeys{"k1": pub},
		Now:    func() time.Time { return now },
	})
}

// released is the check of the client package v1.62.0, and of each release
// before it. The sites run these releases, so this copy must not change.
func released(pub ed25519.PublicKey, d Domain, raw string, now time.Time) error {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ErrInvalid
	}

	var h Header
	if err := decodePart(parts[0], &h); err != nil {
		return ErrInvalid
	}

	if h.Alg != "EdDSA" || h.Kid == "" || (h.Typ != "" && h.Typ != "JWT") {
		return ErrInvalid
	}

	sig, err := enc.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return ErrInvalid
	}

	var c Claims
	if err := decodePart(parts[1], &c); err != nil {
		return ErrInvalid
	}

	if c.Issuer != d.LoginURL() || c.Audience != d.Audience() || c.Subject == "" ||
		c.Session == "" {
		return ErrInvalid
	}

	if now.After(time.Unix(c.Expires, 0).Add(30 * time.Second)) {
		return ErrExpired
	}

	return nil
}

// TestReleasedClientsRefuseScopes checks the three marks that each stop a
// token with a scope in a site that runs an old client: the type, the
// audience and the missing session.
func TestReleasedClientsRefuseScopes(t *testing.T) {
	pub, priv := newKey(t)

	as := func(typ string, edit func(map[string]any)) string {
		b, _ := json.Marshal(scopedClaims(ScopeTasks))
		m := map[string]any{}
		_ = json.Unmarshal(b, &m)

		edit(m)

		s, err := signAs(priv, "k1", typ, m)
		if err != nil {
			t.Fatal(err)
		}

		return s
	}
	aud := func(m map[string]any) { m["aud"] = MklvTech.Audience() }
	sid := func(m map[string]any) { m["sid"] = "sess-1" }

	// With none of the marks, the token is a session token. So each case
	// below fails for its own mark.
	plain := as(TypeAccess, func(m map[string]any) { aud(m); sid(m) })
	if err := released(pub, MklvTech, plain, t0); err != nil {
		t.Fatalf("the control token: %v", err)
	}

	for name, raw := range map[string]string{
		"the real token":  signScoped(t, priv, scopedClaims(ScopeTasks)),
		"only the type":   as(TypeScoped, func(m map[string]any) { aud(m); sid(m) }),
		"only the aud":    as(TypeAccess, sid),
		"only no session": as(TypeAccess, aud),
	} {
		if err := released(pub, MklvTech, raw, t0); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: the released client says %v", name, err)
		}

		v := mklvClient(pub, t0).verifier
		if _, err := v.Verify(context.Background(), raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Verify says %v", name, err)
		}
	}
}

func TestVerifyScopedRejects(t *testing.T) {
	pub, priv := newKey(t)
	_, other := newKey(t)
	v := mklvClient(pub, t0).verifier

	edit := func(f func(*ScopedClaims)) string {
		c := scopedClaims(ScopeTasks)
		f(c)

		return signScoped(t, priv, c)
	}

	good := edit(func(*ScopedClaims) {})
	if c, err := v.VerifyScoped(context.Background(), good); err != nil || c.Scope != ScopeTasks {
		t.Fatalf("good: %+v, %v", c, err)
	}

	session := sign(t, priv, "k1", sessionClaims())
	typed, _ := signAs(priv, "k1", TypeScoped, sessionClaims())
	parts := strings.Split(good, ".")
	strong := strings.Split(edit(func(c *ScopedClaims) { c.Subject = "user-2" }), ".")

	for name, test := range map[string]struct {
		raw  string
		want error
	}{
		"a session token":               {session, ErrInvalid},
		"session claims with the type":  {typed, ErrInvalid},
		"another key":                   {signScoped(t, other, scopedClaims(ScopeTasks)), ErrInvalid},
		"the payload of another token":  {parts[0] + "." + strong[1] + "." + parts[2], ErrInvalid},
		"another issuer":                {edit(func(c *ScopedClaims) { c.Issuer = DefaultLoginURL }), ErrInvalid},
		"the audience of keyforge":      {edit(func(c *ScopedClaims) { c.Audience = KeyforgeCards.ScopedAudience() }), ErrInvalid},
		"the audience of a session":     {edit(func(c *ScopedClaims) { c.Audience = MklvTech.Audience() }), ErrInvalid},
		"no user":                       {edit(func(c *ScopedClaims) { c.Subject = "" }), ErrInvalid},
		"no scope":                      {edit(func(c *ScopedClaims) { c.Scope = "" }), ErrInvalid},
		"made in the future":            {edit(func(c *ScopedClaims) { c.IssuedAt = t0.Add(time.Hour).Unix() }), ErrInvalid},
		"no end":                        {edit(func(c *ScopedClaims) { c.Expires = 0 }), ErrExpired},
		"expired":                       {edit(func(c *ScopedClaims) { c.Expires = t0.Add(-time.Minute).Unix() }), ErrExpired},
		"the text of a personal token":  {PersonalTokenPrefix + strings.Repeat("a", 43), ErrInvalid},
		"a raw personal token and dots": {PersonalTokenPrefix + "a.b.c", ErrInvalid},
	} {
		if _, err := v.VerifyScoped(context.Background(), test.raw); !errors.Is(err, test.want) {
			t.Errorf("%s: %v, want %v", name, err, test.want)
		}
	}
}

// seen answers 200 with the scope of the user, or "session" for a browser.
func seen(w http.ResponseWriter, r *http.Request) {
	u := UserFrom(r.Context())

	switch {
	case u == nil:
		_, _ = io.WriteString(w, "nobody")
	case u.Scope == "":
		_, _ = io.WriteString(w, "session")
	default:
		_, _ = io.WriteString(w, u.Scope)
	}
}

// TestScopeNeedsRequireScope checks that a token with a scope is nobody on
// each route that does not ask for its scope, as a Bearer token and as a
// cookie.
func TestScopeNeedsRequireScope(t *testing.T) {
	pub, priv := newKey(t)
	c := mklvClient(pub, t0)
	raw := signScoped(t, priv, scopedClaims(ScopeTasks))
	h := http.HandlerFunc(seen)

	for name, test := range map[string]struct {
		h    http.Handler
		code int
		body string
	}{
		"Middleware":   {h, http.StatusOK, "nobody"},
		"RequireUser":  {c.RequireUser(h), http.StatusUnauthorized, ""},
		"RequireRole":  {c.RequireRole(h, RoleTasksUser), http.StatusUnauthorized, ""},
		"RequireAdmin": {c.RequireAdmin(h), http.StatusUnauthorized, ""},
	} {
		for how, set := range map[string]func(*http.Request){
			"bearer": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+raw) },
			"cookie": func(r *http.Request) {
				r.AddCookie(&http.Cookie{Name: MklvTech.SessionCookie(), Value: raw})
			},
		} {
			r := httptest.NewRequest(http.MethodGet, "https://tasks.mklv.tech/api/x", nil)
			set(r)

			w := httptest.NewRecorder()
			c.Middleware(test.h).ServeHTTP(w, r)

			if w.Code != test.code || (test.body != "" && w.Body.String() != test.body) {
				t.Errorf("%s, %s: %d %s", name, how, w.Code, w.Body)
			}
		}
	}
}

func TestRequireScope(t *testing.T) {
	pub, priv := newKey(t)
	c := mklvClient(pub, t0)
	h := http.HandlerFunc(seen)
	both := c.RequireScope(h, ScopeTasks, ScopeTasksAgents)
	onlyTasks := c.RequireScope(h, ScopeTasks)

	tasks := signScoped(t, priv, scopedClaims(ScopeTasks))
	agents := signScoped(t, priv, scopedClaims(ScopeTasksAgents))
	unknown := signScoped(t, priv, scopedClaims("tasks:later"))

	old := scopedClaims(ScopeTasks)
	old.Expires = t0.Add(-time.Minute).Unix()

	session := sign(t, priv, "k1", sessionClaims())
	stranger := sessionClaims()
	stranger.Roles = nil

	for name, test := range map[string]struct {
		h              http.Handler
		bearer, cookie string
		code           int
		body, header   string
	}{
		"tasks":                     {both, tasks, "", 200, ScopeTasks, ""},
		"agents":                    {both, agents, "", 200, ScopeTasksAgents, ""},
		"agents on a tasks route":   {onlyTasks, agents, "", 403, "", `Bearer error="insufficient_scope"`},
		"a scope of a newer login":  {both, unknown, "", 401, "", `Bearer error="invalid_token"`},
		"expired":                   {both, signScoped(t, priv, old), "", 401, "", `Bearer error="invalid_token"`},
		"junk":                      {both, "junk", "", 401, "", `Bearer error="invalid_token"`},
		"a raw personal token":      {both, PersonalTokenPrefix + "x", "", 401, "", `Bearer error="invalid_token"`},
		"a browser":                 {both, "", session, 200, "session", ""},
		"a browser without role":    {both, "", sign(t, priv, "k1", stranger), 403, "", ""},
		"nobody":                    {both, "", "", 401, "", ""},
		"a cookie hides the header": {both, tasks, "junk", 401, "", ""},
		"a token as the cookie":     {both, "", tasks, 401, "", ""},
		"no scope named":            {c.RequireScope(h), tasks, "", 403, "", `Bearer error="insufficient_scope"`},
		"admin inside": {
			c.RequireScope(c.RequireAdmin(h), ScopeTasks), tasks, "", 403, "", "",
		},
		"another role inside": {
			c.RequireScope(c.RequireRole(h, RoleCodexJudge), ScopeTasks), tasks, "", 403, "", "",
		},
		"a smaller list inside": {
			c.RequireScope(onlyTasks, ScopeTasks, ScopeTasksAgents), agents, "", 403, "",
			`Bearer error="insufficient_scope"`,
		},
	} {
		r := httptest.NewRequest(http.MethodGet, "https://tasks.mklv.tech/api/x", nil)
		if test.bearer != "" {
			r.Header.Set("Authorization", "Bearer "+test.bearer)
		}

		if test.cookie != "" {
			r.AddCookie(&http.Cookie{Name: MklvTech.SessionCookie(), Value: test.cookie})
		}

		w := httptest.NewRecorder()
		c.Middleware(test.h).ServeHTTP(w, r)

		if w.Code != test.code || (test.body != "" && w.Body.String() != test.body) ||
			w.Header().Get("WWW-Authenticate") != test.header {
			t.Errorf("%s: %d %q %v", name, w.Code, w.Body, w.Header())
		}
	}
}

// TestScopedUser pins what a site sees: no admin flag, no session and no
// recent sign-in.
func TestScopedUser(t *testing.T) {
	pub, priv := newKey(t)
	c := mklvClient(pub, t0)

	var got *User

	h := c.RequireScope(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = UserFrom(r.Context())
	}), ScopeTasks)

	r := httptest.NewRequest(http.MethodPost, "https://tasks.mklv.tech/api/x", nil)
	r.Header.Set("Authorization", "Bearer "+signScoped(t, priv, scopedClaims(ScopeTasks)))

	// A POST of a program passes the cross-origin check.
	CrossOrigin(OriginPolicy{})(c.Middleware(h)).ServeHTTP(httptest.NewRecorder(), r)

	if got == nil || got.ID != "user-1" || got.Scope != ScopeTasks || got.Admin ||
		got.SessionID != "" || got.Fresh(t0) || !got.HasRole(RoleTasksUser) || len(got.Roles) != 1 {
		t.Fatalf("user %+v", got)
	}
}

// TestAdminWithScope checks that RequireAdmin refuses a user with a scope,
// also if the admin flag is set.
func TestAdminWithScope(t *testing.T) {
	c := New(Config{Now: func() time.Time { return t0 }})
	u := &User{ID: "user-1", Admin: true, AuthTime: t0, Scope: ScopeTasks}

	r := httptest.NewRequest(http.MethodGet, "https://chains.keyforge.cards/admin", nil)
	w := httptest.NewRecorder()
	c.RequireAdmin(http.HandlerFunc(seen)).ServeHTTP(w, r.WithContext(WithUser(r.Context(), u)))

	if w.Code != http.StatusForbidden {
		t.Fatalf("%d", w.Code)
	}
}

// TestScopes checks that each scope has a domain and a role that exist, and
// that keyforge.cards has no scope.
func TestScopes(t *testing.T) {
	names := map[string]bool{}

	for _, s := range Scopes {
		if s.Name == "" || names[s.Name] || !KnownRole(s.Role) ||
			(s.Domain != KeyforgeCards && s.Domain != MklvTech) {
			t.Errorf("scope %+v", s)
		}

		names[s.Name] = true
	}

	if n := len(ScopesOf(KeyforgeCards)); n != 0 {
		t.Errorf("keyforge.cards has %d scopes", n)
	}

	// A site of keyforge.cards refuses a scope of mklv.tech.
	pub, priv := newKey(t)
	kf := New(Config{Keys: StaticKeys{"k1": pub}, Now: func() time.Time { return t0 }})
	r := httptest.NewRequest(http.MethodGet, "https://chains.keyforge.cards/x", nil)
	r.Header.Set("Authorization", "Bearer "+signScoped(t, priv, scopedClaims(ScopeTasks)))

	w := httptest.NewRecorder()
	kf.Middleware(kf.RequireScope(http.HandlerFunc(seen), ScopeTasks)).ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("keyforge.cards: %d", w.Code)
	}
}
