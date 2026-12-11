package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

// fakeIDP is an OpenID Connect provider for tests. It checks PKCE and puts
// the nonce of the authorization request into the ID token.
type fakeIDP struct {
	srv  *httptest.Server
	key  *rsa.PrivateKey
	mu   sync.Mutex
	code map[string][2]string // code -> challenge, nonce
	// idNonce replaces the nonce in the ID token when set.
	idNonce string
}

func newIDP(t *testing.T) *fakeIDP {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	f := &fakeIDP{key: key, code: map[string][2]string{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)

	mux.HandleFunc(
		"/.well-known/openid-configuration",
		func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                f.srv.URL,
				"authorization_endpoint":                f.srv.URL + "/auth",
				"token_endpoint":                        f.srv.URL + "/token",
				"jwks_uri":                              f.srv.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		},
	)
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"},
		}})
	})
	mux.HandleFunc("/token", f.token)

	return f
}

// authorize stands in for the consent page: it reads the auth URL and
// returns a code.
func (f *fakeIDP) authorize(t *testing.T, authURL string) string {
	t.Helper()

	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}

	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" {
		t.Fatalf("auth URL without PKCE or state: %s", authURL)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.code["code-1"] = [2]string{q.Get("code_challenge"), q.Get("nonce")}

	return "code-1"
}

func (f *fakeIDP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()

	f.mu.Lock()
	c, ok := f.code[r.PostForm.Get("code")]
	delete(f.code, r.PostForm.Get("code"))
	f.mu.Unlock()

	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != c[0] {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)

		return
	}

	nonce := c[1]
	if f.idNonce != "" {
		nonce = f.idNonce
	}

	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key},
		(&jose.SignerOptions{}).WithHeader("kid", "k"))
	claims, _ := json.Marshal(map[string]any{
		"iss": f.srv.URL, "aud": "client-1", "sub": "g-123", "nonce": nonce,
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"email": "ada@example.com", "email_verified": true, "name": "Ada",
	})
	sig, _ := signer.Sign(claims)
	idt, _ := sig.CompactSerialize()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": idt,
	})
}

func google(f *fakeIDP) *Google {
	return &Google{
		ClientID:     "client-1",
		ClientSecret: "s",
		RedirectURL:  "https://login.keyforge.cards/callback/google",
		Issuer:       f.srv.URL,
		HTTP:         f.srv.Client(),
	}
}

func TestGoogle(t *testing.T) {
	f := newIDP(t)
	g := google(f)
	ctx := context.Background()
	verifier := oauth2.GenerateVerifier()

	u, err := g.AuthURL(ctx, "state-1", "nonce-1", verifier, false)
	if err != nil {
		t.Fatal(err)
	}

	ext, err := g.Exchange(ctx, f.authorize(t, u), verifier, "nonce-1")
	if err != nil {
		t.Fatal(err)
	}

	if ext.Subject != "g-123" || !ext.EmailVerified || ext.Email != "ada@example.com" {
		t.Fatalf("identity %+v", ext)
	}
}

func TestGoogleRejects(t *testing.T) {
	ctx := context.Background()

	t.Run("nonce mismatch", func(t *testing.T) {
		f := newIDP(t)
		f.idNonce = "attacker-nonce"
		g := google(f)
		v := oauth2.GenerateVerifier()
		u, _ := g.AuthURL(ctx, "s", "nonce-1", v, false)

		if _, err := g.Exchange(ctx, f.authorize(t, u), v, "nonce-1"); !errors.Is(err, ErrNonce) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("wrong PKCE verifier", func(t *testing.T) {
		f := newIDP(t)
		g := google(f)
		u, _ := g.AuthURL(ctx, "s", "n", oauth2.GenerateVerifier(), false)

		if _, err := g.Exchange(
			ctx,
			f.authorize(t, u),
			oauth2.GenerateVerifier(),
			"n",
		); err == nil {
			t.Fatal("exchange passed with another verifier")
		}
	})

	t.Run("replayed code", func(t *testing.T) {
		f := newIDP(t)
		g := google(f)
		v := oauth2.GenerateVerifier()
		u, _ := g.AuthURL(ctx, "s", "n", v, false)
		code := f.authorize(t, u)

		if _, err := g.Exchange(ctx, code, v, "n"); err != nil {
			t.Fatal(err)
		}

		if _, err := g.Exchange(ctx, code, v, "n"); err == nil {
			t.Fatal("a code worked twice")
		}
	})

	t.Run("token from another client", func(t *testing.T) {
		f := newIDP(t)
		g := google(f)
		g.ClientID = "other-client"
		v := oauth2.GenerateVerifier()
		u, _ := g.AuthURL(ctx, "s", "n", v, false)

		if _, err := g.Exchange(ctx, f.authorize(t, u), v, "n"); err == nil {
			t.Fatal("an ID token for another audience passed")
		}
	})
}

func TestDiscord(t *testing.T) {
	var challenge string

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))

		if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge ||
			r.PostForm.Get("client_secret") != "secret" {
			w.WriteHeader(http.StatusBadRequest)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"at","token_type":"Bearer","expires_in":600}`)
	})
	mux.HandleFunc("/api/users/@me", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at" {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		_, _ = io.WriteString(
			w,
			`{"id":"80351110224678912","username":"ada","global_name":"Ada","email":"ada@example.com","verified":false}`,
		)
	})

	d := &Discord{
		ClientID:     "c",
		ClientSecret: "secret",
		RedirectURL:  "https://login.keyforge.cards/callback/discord",
		AuthURLBase:  srv.URL + "/authorize",
		TokenURL:     srv.URL + "/token",
		API:          srv.URL + "/api",
		HTTP:         srv.Client(),
	}
	v := oauth2.GenerateVerifier()

	u, _ := d.AuthURL(context.Background(), "state", "", v, false)
	pu, _ := url.Parse(u)
	challenge = pu.Query().Get("code_challenge")

	if pu.Query().Get("scope") != "identify email" {
		t.Fatalf("scopes %q", pu.Query().Get("scope"))
	}

	ext, err := d.Exchange(context.Background(), "code", v, "")
	if err != nil {
		t.Fatal(err)
	}

	// Discord reports the email as not verified: it must stay unverified.
	if ext.Subject != "80351110224678912" || ext.EmailVerified || ext.Name != "Ada" {
		t.Fatalf("identity %+v", ext)
	}

	if _, err := d.Exchange(
		context.Background(),
		"code",
		oauth2.GenerateVerifier(),
		"",
	); err == nil {
		t.Fatal("wrong verifier passed")
	}
}

func TestGooglePrompt(t *testing.T) {
	g := google(newIDP(t))
	ctx := context.Background()

	for _, tc := range []struct {
		choose bool
		want   string
	}{{false, ""}, {true, "select_account"}} {
		u, err := g.AuthURL(ctx, "s", "n", oauth2.GenerateVerifier(), tc.choose)
		if err != nil {
			t.Fatal(err)
		}

		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}

		if got := parsed.Query().Get("prompt"); got != tc.want {
			t.Errorf("choose %v: prompt %q, want %q", tc.choose, got, tc.want)
		}
	}
}
