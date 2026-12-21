package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return pub, priv
}

func claims() *Claims {
	return &Claims{
		Issuer:   DefaultLoginURL,
		Audience: DefaultAudience,
		Subject:  "user-1",
		Session:  "sess-1",
		IssuedAt: t0.Unix(),
		Expires:  t0.Add(15 * time.Minute).Unix(),
		AuthTime: t0.Unix(),
		Name:     "Ada",
		Avatar:   &Avatar{CardID: "x", Image: "cota/001.webp", Crop: [3]int{65, 35, 170}},
	}
}

func sign(t *testing.T, priv ed25519.PrivateKey, kid string, c *Claims) string {
	t.Helper()

	s, err := Sign(priv, kid, c)
	if err != nil {
		t.Fatal(err)
	}

	return s
}

func verifier(pub ed25519.PublicKey, now time.Time) *Verifier {
	return &Verifier{
		Keys:     StaticKeys{"k1": pub},
		Issuer:   DefaultLoginURL,
		Audience: DefaultAudience,
		Now:      func() time.Time { return now },
	}
}

func TestVerifyGood(t *testing.T) {
	pub, priv := newKey(t)

	c, err := verifier(
		pub,
		t0.Add(time.Minute),
	).Verify(context.Background(), sign(t, priv, "k1", claims()))
	if err != nil {
		t.Fatal(err)
	}

	if c.Subject != "user-1" || c.Avatar.CardID != "x" {
		t.Fatalf("claims = %+v", c)
	}
}

func TestVerifyRejects(t *testing.T) {
	pub, priv := newKey(t)
	_, other := newKey(t)
	good := sign(t, priv, "k1", claims())

	parts := strings.Split(good, ".")
	noneHeader := enc.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`))
	hsHeader := enc.EncodeToString([]byte(`{"alg":"HS256","kid":"k1"}`))

	tamper := claims()
	tamper.Subject = "admin"
	tamperedPayload, _ := json.Marshal(tamper)

	wrongIss := claims()
	wrongIss.Issuer = "https://evil.example"

	wrongAud := claims()
	wrongAud.Audience = "evil.example"

	future := claims()
	future.IssuedAt = t0.Add(time.Hour).Unix()

	cases := map[string]struct {
		token string
		want  error
	}{
		"bad signature": {sign(t, other, "k1", claims()), ErrInvalid},
		"tampered payload": {
			parts[0] + "." + enc.EncodeToString(tamperedPayload) + "." + parts[2],
			ErrInvalid,
		},
		"alg none":          {noneHeader + "." + parts[1] + ".", ErrInvalid},
		"alg none with sig": {noneHeader + "." + parts[1] + "." + parts[2], ErrInvalid},
		"alg HS256":         {hsHeader + "." + parts[1] + "." + parts[2], ErrInvalid},
		"unknown kid":       {sign(t, priv, "k2", claims()), ErrNoKey},
		"wrong issuer":      {sign(t, priv, "k1", wrongIss), ErrInvalid},
		"wrong audience":    {sign(t, priv, "k1", wrongAud), ErrInvalid},
		"issued in future":  {sign(t, priv, "k1", future), ErrInvalid},
		"two parts":         {parts[0] + "." + parts[1], ErrInvalid},
		"empty":             {"", ErrInvalid},
		"huge":              {strings.Repeat("a", maxToken+1), ErrInvalid},
	}

	v := verifier(pub, t0.Add(time.Minute))
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), tc.token); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifyExpired(t *testing.T) {
	pub, priv := newKey(t)
	tok := sign(t, priv, "k1", claims())

	c, err := verifier(pub, t0.Add(16*time.Minute)).Verify(context.Background(), tok)
	if !errors.Is(err, ErrExpired) || c == nil {
		t.Fatalf("err = %v, claims = %v", err, c)
	}

	// Inside the leeway it still passes.
	if _, err := verifier(
		pub,
		t0.Add(15*time.Minute+10*time.Second),
	).Verify(context.Background(), tok); err != nil {
		t.Fatalf("inside leeway: %v", err)
	}
}

func jwksServer(
	t *testing.T,
	kid string,
	pub ed25519.PublicKey,
	hits *atomic.Int32,
) *httptest.Server {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(JWKSDocument{Keys: []JWK{PublicJWK(kid, pub)}})
	}))
	t.Cleanup(srv.Close)

	return srv
}

func TestJWKSCacheAndRefetchLimit(t *testing.T) {
	pub, _ := newKey(t)

	var hits atomic.Int32

	srv := jwksServer(t, "k1", pub, &hits)
	now := t0
	j := NewJWKS(srv.URL, srv.Client())
	j.Now = func() time.Time { return now }

	if _, err := j.Key(context.Background(), "k1"); err != nil {
		t.Fatal(err)
	}

	if _, err := j.Key(context.Background(), "k1"); err != nil || hits.Load() != 1 {
		t.Fatalf("cached: err %v, hits %d", err, hits.Load())
	}

	// Forged key IDs fetch at most once a minute.
	for range 5 {
		if _, err := j.Key(context.Background(), "forged"); err == nil {
			t.Fatal("forged kid passed")
		}
	}

	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1 inside the refetch limit", hits.Load())
	}

	now = now.Add(JWKSMinRefetch)
	_, _ = j.Key(context.Background(), "forged")

	if hits.Load() != 2 {
		t.Fatalf("hits = %d, want 2 after the limit", hits.Load())
	}
}

func TestJWKSRotation(t *testing.T) {
	pub1, _ := newKey(t)
	pub2, _ := newKey(t)

	var hits atomic.Int32

	keys := map[string]ed25519.PublicKey{"k1": pub1}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)

		doc := JWKSDocument{}
		for kid, k := range keys {
			doc.Keys = append(doc.Keys, PublicJWK(kid, k))
		}

		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)

	now := t0
	j := NewJWKS(srv.URL, srv.Client())
	j.Now = func() time.Time { return now }

	if _, err := j.Key(context.Background(), "k1"); err != nil {
		t.Fatal(err)
	}

	// The login service rotates: k2 appears. A token of k2 fetches again.
	keys["k2"] = pub2
	now = now.Add(2 * time.Minute)

	if _, err := j.Key(context.Background(), "k2"); err != nil {
		t.Fatalf("new key: %v", err)
	}

	// The server fails: the cache keeps the keys.
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	now = now.Add(2 * JWKSTTL)

	if _, err := j.Key(context.Background(), "k1"); err != nil {
		t.Fatalf("stale keys must stay on a fetch error: %v", err)
	}
}

func TestParseJWKSSkipsOtherKeys(t *testing.T) {
	body := `{"keys":[{"kty":"RSA","kid":"r","n":"x","e":"AQAB"},{"kty":"OKP","crv":"Ed25519","kid":"short","x":"AAAA"}]}`
	if _, err := ParseJWKS([]byte(body)); err == nil {
		t.Fatal("want an error for a JWKS without Ed25519 keys")
	}
}

func testClient(t *testing.T, now *time.Time) (*Client, ed25519.PrivateKey) {
	t.Helper()

	pub, priv := newKey(t)

	return New(Config{Keys: StaticKeys{"k1": pub}, Now: func() time.Time { return *now }}), priv
}

func request(method, target, token string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	if token != "" {
		r.AddCookie(&http.Cookie{Name: CookieName, Value: token})
	}

	return r
}

func TestMiddleware(t *testing.T) {
	now := t0.Add(time.Minute)
	c, priv := testClient(t, &now)
	tok := sign(t, priv, "k1", claims())

	var got *User

	var state State

	h := c.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got, state = UserFrom(r.Context()), StateFrom(r.Context())
	}))

	h.ServeHTTP(
		httptest.NewRecorder(),
		request(http.MethodGet, "https://chains.keyforge.cards/", tok),
	)

	if got == nil || got.ID != "user-1" || got.AvatarCardID() != "x" || state != SignedIn {
		t.Fatalf("user = %+v, state %v", got, state)
	}

	// A similar cookie name does not count.
	r := httptest.NewRequest(http.MethodGet, "https://chains.keyforge.cards/", nil)
	r.AddCookie(&http.Cookie{Name: "kf_session_old", Value: tok})
	h.ServeHTTP(httptest.NewRecorder(), r)

	if got != nil || state != Anonymous {
		t.Fatalf("other cookie name: user %+v", got)
	}

	// An expired token on a navigation goes through refresh.
	now = t0.Add(time.Hour)
	r = request(http.MethodGet, "https://chains.keyforge.cards/d/2026-12-01?x=1", tok)
	r.Header.Set("Sec-Fetch-Mode", "navigate")

	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther ||
		loc != "https://login.keyforge.cards/refresh?return=https%3A%2F%2Fchains.keyforge.cards%2Fd%2F2026-12-01%3Fx%3D1" {
		t.Fatalf("code %d, location %q", w.Code, loc)
	}

	// Back from refresh a moment ago: no second redirect, so a lost cookie
	// cannot loop.
	r.AddCookie(&http.Cookie{Name: RefreshedCookie, Value: "1"})

	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code == http.StatusSeeOther || got != nil || state != Expired {
		t.Fatalf("just refreshed: code %d, user %+v, state %v", w.Code, got, state)
	}

	// An expired token on a POST stays anonymous and expired.
	h.ServeHTTP(
		httptest.NewRecorder(),
		request(http.MethodPost, "https://chains.keyforge.cards/guess", tok),
	)

	if got != nil || state != Expired {
		t.Fatalf("POST with expired token: user %+v, state %v", got, state)
	}
}

func TestRequireAdmin(t *testing.T) {
	now := t0.Add(time.Minute)
	c, priv := testClient(t, &now)

	admin := claims()
	admin.Admin = true
	admin.Expires = t0.Add(time.Hour).Unix()

	adminTok := sign(t, priv, "k1", admin)
	userTok := sign(t, priv, "k1", claims())

	h := c.Middleware(c.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})))

	serve := func(tok string, nav bool) *httptest.ResponseRecorder {
		r := request(http.MethodGet, "https://chains.keyforge.cards/admin", tok)
		if nav {
			r.Header.Set("Sec-Fetch-Mode", "navigate")
		}

		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)

		return w
	}

	if w := serve(
		adminTok,
		true,
	); w.Code != http.StatusTeapot ||
		w.Header().Get("X-Robots-Tag") == "" {
		t.Fatalf("fresh admin: %d", w.Code)
	}

	if w := serve(userTok, true); w.Code != http.StatusForbidden {
		t.Fatalf("non-admin: %d", w.Code)
	}

	if w := serve("", true); w.Code != http.StatusSeeOther ||
		!strings.HasPrefix(w.Header().Get("Location"), "https://login.keyforge.cards/?return=") {
		t.Fatalf("anonymous: %d %s", w.Code, w.Header().Get("Location"))
	}

	if w := serve("", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous API: %d", w.Code)
	}

	// 20 minutes after the sign-in, the admin must sign in again.
	now = t0.Add(20 * time.Minute)
	if w := serve(adminTok, true); w.Code != http.StatusSeeOther ||
		!strings.Contains(w.Header().Get("Location"), "reauth=1") {
		t.Fatalf("stale admin: %d %s", w.Code, w.Header().Get("Location"))
	}

	if w := serve(adminTok, false); w.Code != http.StatusUnauthorized {
		t.Fatalf("stale admin API: %d", w.Code)
	}
}

func TestCrossOrigin(t *testing.T) {
	h := CrossOrigin(OriginPolicy{Origins: []string{"https://chains.keyforge.cards"}})(
		http.HandlerFunc(
			func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
		),
	)

	cases := []struct {
		name    string
		method  string
		headers map[string]string
		want    int
	}{
		{
			"GET from anywhere",
			http.MethodGet,
			map[string]string{"Origin": "https://evil.example"},
			http.StatusNoContent,
		},
		{
			"same origin fetch metadata",
			http.MethodPost,
			map[string]string{"Sec-Fetch-Site": "same-origin"},
			http.StatusNoContent,
		},
		{
			"allowed origin",
			http.MethodPost,
			map[string]string{"Origin": "https://chains.keyforge.cards"},
			http.StatusNoContent,
		},
		{
			"cross-origin POST",
			http.MethodPost,
			map[string]string{"Origin": "https://evil.example"},
			http.StatusForbidden,
		},
		{
			"other keyforge site",
			http.MethodPost,
			map[string]string{"Origin": "https://bingo.keyforge.cards"},
			http.StatusForbidden,
		},
		{
			"lookalike origin",
			http.MethodPost,
			map[string]string{"Origin": "https://chains.keyforge.cards.evil.example"},
			http.StatusForbidden,
		},
		{
			"http downgrade",
			http.MethodPost,
			map[string]string{"Origin": "http://chains.keyforge.cards"},
			http.StatusForbidden,
		},
		{"null origin", http.MethodPost, map[string]string{"Origin": "null"}, http.StatusForbidden},
		{
			"no origin, good referer",
			http.MethodPost,
			map[string]string{"Referer": "https://chains.keyforge.cards/x"},
			http.StatusNoContent,
		},
		{
			"no origin, bad referer",
			http.MethodPost,
			map[string]string{"Referer": "https://evil.example/x"},
			http.StatusForbidden,
		},
		{"no headers", http.MethodDelete, nil, http.StatusForbidden},
		{
			"bearer token from an extension",
			http.MethodPost,
			map[string]string{"Authorization": "Bearer abc", "Origin": "chrome-extension://xyz"},
			http.StatusNoContent,
		},
		{
			"empty bearer token",
			http.MethodPost,
			map[string]string{"Authorization": "Bearer ", "Origin": "https://evil.example"},
			http.StatusForbidden,
		},
		{
			"cross-site fetch metadata",
			http.MethodPost,
			map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
			http.StatusForbidden,
		},
		{
			"localhost without dev",
			http.MethodPost,
			map[string]string{"Origin": "http://localhost:8080"},
			http.StatusForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "https://chains.keyforge.cards/guess", nil)
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}

			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)

			if w.Code != tc.want {
				t.Fatalf("code = %d, want %d", w.Code, tc.want)
			}
		})
	}

	dev := OriginPolicy{Dev: true}
	if !dev.Allows("http://localhost:8080") || dev.Allows("http://localhost.evil.example") ||
		dev.Allows("https://evil.example") {
		t.Fatal("dev policy")
	}
}

func TestAvatarStyle(t *testing.T) {
	a := &Avatar{Image: "cota/001.webp", Crop: [3]int{60, 30, 150}}
	if got := a.ImageStyle(); got != "width:200.000%;margin-left:-40.000%;margin-top:-20.000%" {
		t.Fatalf("style = %q", got)
	}

	if a.ImageURL() != ImageBase+"cota/001.webp" {
		t.Fatal(a.ImageURL())
	}

	if (&Avatar{Image: "../x"}).ImageURL() != "" {
		t.Fatal("path traversal in image path")
	}
}

func TestURLs(t *testing.T) {
	c := New(Config{Keys: StaticKeys{}})
	if got := c.StepUpURL("https://admin.keyforge.cards/"); got !=
		"https://login.keyforge.cards/?reauth=1&return=https%3A%2F%2Fadmin.keyforge.cards%2F" {
		t.Fatal(got)
	}

	r := httptest.NewRequest(http.MethodGet, "http://localhost:8080/x", nil)
	if RequestURL(r) != "http://localhost:8080/x" {
		t.Fatal(RequestURL(r))
	}
}

func TestVersionHandler(t *testing.T) {
	w := httptest.NewRecorder()
	VersionHandler("v1.2.3").ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/version", nil))

	if strings.TrimSpace(w.Body.String()) != `{"version":"v1.2.3"}` {
		t.Fatal(w.Body.String())
	}
}

func TestCrossOriginBearerWithCookie(t *testing.T) {
	h := CrossOrigin(OriginPolicy{})(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
	))

	// A browser sends the cookie on its own, so the header does not prove
	// that the request is not forged.
	r := httptest.NewRequest(http.MethodPost, "https://decks.keyforge.cards/x", nil)
	r.Header.Set("Authorization", "Bearer abc")
	r.Header.Set("Origin", "https://evil.example")
	r.AddCookie(&http.Cookie{Name: CookieName, Value: "t"})

	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("code %d", w.Code)
	}
}

func TestAuthenticateBearer(t *testing.T) {
	now := t0.Add(time.Minute)
	c, priv := testClient(t, &now)
	tok := sign(t, priv, "k1", claims())

	r := httptest.NewRequest(http.MethodPost, "https://decks.keyforge.cards/api/x", nil)
	r.Header.Set("Authorization", "Bearer "+tok)

	if u, s := c.Authenticate(r); u == nil || u.ID != "user-1" || s != SignedIn {
		t.Fatalf("bearer: %+v %v", u, s)
	}

	r.Header.Set("Authorization", "Bearer garbage")

	if u, s := c.Authenticate(r); u != nil || s != Anonymous {
		t.Fatalf("bad bearer: %+v %v", u, s)
	}
}

func TestRequireRole(t *testing.T) {
	now := t0.Add(time.Minute)
	c, priv := testClient(t, &now)

	judge := claims()
	judge.Roles = []string{RoleCodexJudge}
	judge.Expires = t0.Add(time.Hour).Unix()

	judgeTok := sign(t, priv, "k1", judge)
	userTok := sign(t, priv, "k1", claims())

	h := c.Middleware(c.RequireRole(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}), RoleCodexJudge, RoleCodexEditor))

	serve := func(tok string) *httptest.ResponseRecorder {
		r := request(http.MethodGet, "https://learn.keyforge.cards/rulings/review", tok)
		r.Header.Set("Sec-Fetch-Mode", "navigate")

		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)

		return w
	}

	if w := serve(judgeTok); w.Code != http.StatusTeapot || w.Header().Get("X-Robots-Tag") == "" {
		t.Fatalf("judge: %d", w.Code)
	}

	if w := serve(userTok); w.Code != http.StatusForbidden {
		t.Fatalf("no role: %d", w.Code)
	}

	if w := serve(""); w.Code != http.StatusSeeOther {
		t.Fatalf("anonymous: %d", w.Code)
	}
}

func TestHasRole(t *testing.T) {
	var none *User
	if none.HasRole(RoleCodexJudge) {
		t.Error("a nil user has a role")
	}

	u := &User{Roles: []string{RoleCodexEditor}}
	if !u.HasRole(RoleCodexJudge, RoleCodexEditor) || u.HasRole(RoleCodexJudge) {
		t.Errorf("HasRole is wrong for %v", u.Roles)
	}

	for _, r := range Roles {
		if !KnownRole(r) {
			t.Errorf("%s is not known", r)
		}
	}

	if KnownRole("admin") {
		t.Error("admin is a known role")
	}
}

func TestLegacyRoles(t *testing.T) {
	u := userOf(&Claims{Roles: []string{"rulings-judge", RoleCodexEditor, "other"}})

	if !u.HasRole(RoleCodexJudge) || !u.HasRole(RoleCodexEditor) || !u.HasRole("other") ||
		u.HasRole("rulings-judge") {
		t.Errorf("roles %v", u.Roles)
	}

	for old, current := range LegacyRoles {
		if !KnownRole(current) || KnownRole(old) {
			t.Errorf("legacy %s -> %s", old, current)
		}
	}
}
