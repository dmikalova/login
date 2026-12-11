// Package oauth holds the sign-in providers: Google (OpenID Connect) and
// Discord (OAuth 2 and /users/@me). Both use the authorization code flow
// with PKCE (S256) and a state value, on the server. Google also gets a
// nonce, which the ID token must carry back.
package oauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/store"
)

// ErrNonce means the ID token does not carry the nonce of the flow.
var ErrNonce = errors.New("the ID token nonce does not match")

// Provider is a sign-in provider.
type Provider interface {
	// Name is the provider ID: google or discord.
	Name() string
	// AuthURL returns the URL of the provider's consent page. With choose, the
	// provider shows its account chooser even if one account is signed in.
	AuthURL(ctx context.Context, state, nonce, verifier string, choose bool) (string, error)
	// Exchange trades the code for the identity of the user.
	Exchange(ctx context.Context, code, verifier, nonce string) (auth.External, error)
}

// GoogleIssuer is the OpenID Connect issuer of Google.
const GoogleIssuer = "https://accounts.google.com"

// Google signs in with Google through OpenID Connect.
type Google struct {
	ClientID     string
	ClientSecret string
	RedirectURL  string
	// Issuer is GoogleIssuer, or a test server.
	Issuer string
	HTTP   *http.Client

	mu       sync.Mutex
	provider *oidc.Provider
}

// Name implements Provider.
func (g *Google) Name() string { return store.ProviderGoogle }

func (g *Google) ctx(ctx context.Context) context.Context {
	if g.HTTP != nil {
		return oidc.ClientContext(ctx, g.HTTP)
	}

	return ctx
}

// discover reads the provider metadata once. A failure is tried again on
// the next sign-in.
func (g *Google) discover(ctx context.Context) (*oidc.Provider, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.provider != nil {
		return g.provider, nil
	}

	issuer := g.Issuer
	if issuer == "" {
		issuer = GoogleIssuer
	}

	p, err := oidc.NewProvider(g.ctx(ctx), issuer)
	if err != nil {
		return nil, fmt.Errorf("google discovery: %w", err)
	}

	g.provider = p

	return p, nil
}

func (g *Google) config(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     g.ClientID,
		ClientSecret: g.ClientSecret,
		RedirectURL:  g.RedirectURL,
		Endpoint:     p.Endpoint(),
		// Only the basic scopes, so the consent screen needs no review.
		Scopes: []string{oidc.ScopeOpenID, "email", "profile"},
	}
}

// AuthURL implements Provider. Without choose, Google signs in a returning
// person with one signed-in account and no chooser; with several accounts it
// still shows the chooser.
func (g *Google) AuthURL(
	ctx context.Context,
	state, nonce, verifier string,
	choose bool,
) (string, error) {
	p, err := g.discover(ctx)
	if err != nil {
		return "", err
	}

	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if choose {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "select_account"))
	}

	return g.config(p).AuthCodeURL(state, opts...), nil
}

// Exchange implements Provider. It checks the ID token signature, issuer,
// audience, expiry and nonce.
func (g *Google) Exchange(
	ctx context.Context,
	code, verifier, nonce string,
) (auth.External, error) {
	p, err := g.discover(ctx)
	if err != nil {
		return auth.External{}, err
	}

	ctx = g.ctx(ctx)

	tok, err := g.config(p).Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return auth.External{}, fmt.Errorf("google token exchange: %w", err)
	}

	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return auth.External{}, errors.New("google sent no ID token")
	}

	idt, err := p.Verifier(&oidc.Config{ClientID: g.ClientID}).Verify(ctx, raw)
	if err != nil {
		return auth.External{}, fmt.Errorf("google ID token: %w", err)
	}

	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(nonce)) != 1 || nonce == "" {
		return auth.External{}, ErrNonce
	}

	var c struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}

	if err := idt.Claims(&c); err != nil {
		return auth.External{}, err
	}

	return auth.External{
		Provider: store.ProviderGoogle, Subject: idt.Subject,
		Email: c.Email, EmailVerified: c.EmailVerified, Name: c.Name,
	}, nil
}

// The Discord endpoints.
const (
	DiscordAuthURL  = "https://discord.com/oauth2/authorize"
	DiscordTokenURL = "https://discord.com/api/oauth2/token"
	DiscordAPI      = "https://discord.com/api"
)

// Discord signs in with Discord through OAuth 2 and /users/@me.
type Discord struct {
	ClientID     string
	ClientSecret string
	RedirectURL  string
	// AuthURLBase, TokenURL and API are the Discord endpoints, or a test
	// server.
	AuthURLBase string
	TokenURL    string
	API         string
	HTTP        *http.Client
}

// Name implements Provider.
func (d *Discord) Name() string { return store.ProviderDiscord }

func (d *Discord) config() *oauth2.Config {
	a, t := d.AuthURLBase, d.TokenURL
	if a == "" {
		a = DiscordAuthURL
	}

	if t == "" {
		t = DiscordTokenURL
	}

	return &oauth2.Config{
		ClientID:     d.ClientID,
		ClientSecret: d.ClientSecret,
		RedirectURL:  d.RedirectURL,
		Endpoint:     oauth2.Endpoint{AuthURL: a, TokenURL: t, AuthStyle: oauth2.AuthStyleInParams},
		Scopes:       []string{"identify", "email"},
	}
}

func (d *Discord) client() *http.Client {
	if d.HTTP != nil {
		return d.HTTP
	}

	return &http.Client{Timeout: 15 * time.Second}
}

// AuthURL implements Provider. Discord has no nonce.
func (d *Discord) AuthURL(_ context.Context, state, _, verifier string, _ bool) (string, error) {
	return d.config().AuthCodeURL(state, oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("prompt", "none")), nil
}

// Exchange implements Provider.
func (d *Discord) Exchange(ctx context.Context, code, verifier, _ string) (auth.External, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, d.client())

	tok, err := d.config().Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return auth.External{}, fmt.Errorf("discord token exchange: %w", err)
	}

	api := d.API
	if api == "" {
		api = DiscordAPI
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+"/users/@me", nil)
	if err != nil {
		return auth.External{}, err
	}

	tok.SetAuthHeader(req)

	resp, err := d.client().Do(req)
	if err != nil {
		return auth.External{}, fmt.Errorf("discord user: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return auth.External{}, fmt.Errorf("discord user: status %d", resp.StatusCode)
	}

	var u struct {
		ID         string `json:"id"`
		Username   string `json:"username"`
		GlobalName string `json:"global_name"`
		Email      string `json:"email"`
		Verified   bool   `json:"verified"`
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&u); err != nil {
		return auth.External{}, fmt.Errorf("discord user: %w", err)
	}

	if u.ID == "" {
		return auth.External{}, errors.New("discord user has no ID")
	}

	name := u.GlobalName
	if name == "" {
		name = u.Username
	}

	return auth.External{
		Provider: store.ProviderDiscord, Subject: u.ID,
		Email: u.Email, EmailVerified: u.Verified && u.Email != "", Name: name,
	}, nil
}
