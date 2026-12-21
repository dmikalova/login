package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dmikalova/keyforge-data/card"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/avatar"
	"github.com/dmikalova/login/internal/keys"
	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/store"
)

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

type outbox struct {
	mu   sync.Mutex
	sent []Message
}

func (o *outbox) Send(_ context.Context, m Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.sent = append(o.sent, m)

	return nil
}

type fixture struct {
	svc   *Service
	store *store.Memory
	keys  *keys.Manager
	mail  *outbox
	now   *time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	now := t0
	s := store.NewMemory()

	ring, err := seal.New("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}

	clock := func() time.Time { return now }
	km := keys.New(s, ring, clock)

	if err := km.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	ds := &card.Dataset{Cards: []card.Card{
		{
			ID:        "troll-brobnar",
			Title:     "Troll",
			Folded:    "troll",
			Printings: []card.Printing{{Image: "cota/100.webp"}},
		},
	}}
	mail := &outbox{}

	return &fixture{
		svc: &Service{
			Store: s, Signer: km, Avatars: avatar.NewStatic(ds), Mailer: mail, Now: clock,
			Config: Config{Issuer: client.DefaultLoginURL, Audience: client.DefaultAudience},
		},
		store: s, keys: km, mail: mail, now: &now,
	}
}

func TestSignInMergesOnlyVerifiedEmail(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	google, err := f.svc.SignIn(
		ctx,
		External{
			Provider:      store.ProviderGoogle,
			Subject:       "g1",
			Email:         "Ada@Example.com",
			EmailVerified: true,
			Name:          "Ada",
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	if google.AvatarCard != "troll-brobnar" || google.Name != "Ada" {
		t.Fatalf("new user %+v", google)
	}

	// Discord reports the same email as verified: one account.
	discord, err := f.svc.SignIn(
		ctx,
		External{
			Provider:      store.ProviderDiscord,
			Subject:       "d1",
			Email:         "ada@example.com",
			EmailVerified: true,
		},
	)
	if err != nil || discord.ID != google.ID {
		t.Fatalf("verified merge: %v %s != %s", err, discord.ID, google.ID)
	}

	// An unverified email with the same address makes a separate account.
	other, err := f.svc.SignIn(
		ctx,
		External{
			Provider:      store.ProviderDiscord,
			Subject:       "d2",
			Email:         "ada@example.com",
			EmailVerified: false,
		},
	)
	if err != nil || other.ID == google.ID {
		t.Fatalf("unverified email merged into the account: %v", err)
	}

	// The same identity again signs in to its own account.
	again, _ := f.svc.SignIn(
		ctx,
		External{Provider: store.ProviderDiscord, Subject: "d2", Email: "ada@example.com"},
	)
	if again.ID != other.ID {
		t.Fatal("known identity went to another account")
	}

	// A clicked email link counts as verified.
	email, _ := f.svc.SignIn(
		ctx,
		External{
			Provider:      store.ProviderEmail,
			Subject:       "ada@example.com",
			Email:         "ada@example.com",
			EmailVerified: true,
		},
	)
	if email.ID != google.ID {
		t.Fatal("email link did not merge")
	}

	counts, _ := f.store.DailyCounts(ctx, t0)
	if len(counts) == 0 {
		t.Fatal("no sign-in counts")
	}
}

func TestLink(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	a, _ := f.svc.SignIn(
		ctx,
		External{
			Provider:      store.ProviderGoogle,
			Subject:       "ga",
			Email:         "a@example.com",
			EmailVerified: true,
		},
	)
	b, _ := f.svc.SignIn(
		ctx,
		External{
			Provider:      store.ProviderDiscord,
			Subject:       "db",
			Email:         "b@example.com",
			EmailVerified: false,
		},
	)

	// b links an unverified identity of its own email: fine.
	if err := f.svc.Link(
		ctx,
		b.ID,
		External{
			Provider:      store.ProviderEmail,
			Subject:       "b@example.com",
			Email:         "b@example.com",
			EmailVerified: true,
		},
	); err != nil {
		t.Fatal(err)
	}

	// b cannot take a's Google identity.
	if err := f.svc.Link(
		ctx,
		b.ID,
		External{Provider: store.ProviderGoogle, Subject: "ga"},
	); !errors.Is(
		err,
		ErrIdentityTaken,
	) {
		t.Fatalf("take another identity: %v", err)
	}

	// b cannot link a new identity with a's verified email.
	if err := f.svc.Link(
		ctx,
		b.ID,
		External{
			Provider:      store.ProviderDiscord,
			Subject:       "dx",
			Email:         "a@example.com",
			EmailVerified: true,
		},
	); !errors.Is(
		err,
		ErrEmailTaken,
	) {
		t.Fatalf("take a verified email: %v", err)
	}

	p, _ := f.svc.Profile(ctx, b.ID)
	if len(p.Identities) != 2 {
		t.Fatalf("identities %d", len(p.Identities))
	}

	if err := f.svc.Unlink(ctx, b.ID, p.Identities[0].ID); err != nil {
		t.Fatal(err)
	}

	p, _ = f.svc.Profile(ctx, b.ID)
	if err := f.svc.Unlink(ctx, b.ID, p.Identities[0].ID); !errors.Is(err, store.ErrLastIdentity) {
		t.Fatalf("unlink the last identity: %v", err)
	}

	_ = a
}

func TestSessionsAndRefresh(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.svc.Config.Admins = []string{}

	u, _ := f.svc.SignIn(ctx, External{Provider: store.ProviderGoogle, Subject: "g", Name: "Ada"})
	f.svc.Config.Admins = []string{u.ID}

	tok, err := f.svc.NewSession(ctx, u.ID, store.ProviderGoogle)
	if err != nil {
		t.Fatal(err)
	}

	v := &client.Verifier{
		Keys:     f.keys,
		Issuer:   client.DefaultLoginURL,
		Audience: client.DefaultAudience,
		Now:      func() time.Time { return *f.now },
	}

	c, err := v.Verify(ctx, tok.Access)
	if err != nil || c.Subject != u.ID || !c.Admin || c.Avatar == nil ||
		c.Avatar.CardID != "troll-brobnar" {
		t.Fatalf("claims %+v %v", c, err)
	}

	// The access token expires after 15 minutes.
	*f.now = t0.Add(20 * time.Minute)
	if _, err := v.Verify(ctx, tok.Access); !errors.Is(err, client.ErrExpired) {
		t.Fatalf("expired token: %v", err)
	}

	next, err := f.svc.Refresh(ctx, tok.Refresh)
	if err != nil || next.Refresh == tok.Refresh {
		t.Fatal(err)
	}

	// The auth time stays the time of the sign-in.
	c, _ = v.Verify(ctx, next.Access)
	if c.AuthTime != t0.Unix() {
		t.Fatalf("auth time %d", c.AuthTime)
	}

	// The same token at once (two tabs, or a lost answer): new tokens, no
	// alarm.
	again, err := f.svc.Refresh(ctx, tok.Refresh)
	if err != nil || again.Access == "" || again.Refresh == "" || again.Refresh == next.Refresh {
		t.Fatalf("race: %+v %v", again, err)
	}

	// A reused refresh token later: the session is revoked and audited.
	*f.now = t0.Add(time.Hour)
	if _, err := f.svc.Refresh(ctx, tok.Refresh); !errors.Is(err, ErrNoSession) {
		t.Fatalf("reuse: %v", err)
	}

	if _, err := f.svc.Refresh(ctx, next.Refresh); !errors.Is(err, ErrNoSession) {
		t.Fatal("the session must be dead after a reuse")
	}

	audit, _ := f.store.RecentAudit(ctx, 5)
	if len(audit) == 0 || audit[0].Action != auditRefreshReuse {
		t.Fatalf("audit %+v", audit)
	}

	// The rolling lifetime: a session unused for a year ends.
	s2, _ := f.svc.NewSession(ctx, u.ID, store.ProviderGoogle)
	*f.now = t0.Add(time.Hour + SessionLifetime + time.Minute)

	if _, err := f.svc.Refresh(ctx, s2.Refresh); !errors.Is(err, ErrNoSession) {
		t.Fatalf("a year without use: %v", err)
	}

	// Garbage tokens.
	for _, bad := range []string{"", strings.Repeat("x", 500), "not-a-token"} {
		if _, err := f.svc.Refresh(ctx, bad); !errors.Is(err, ErrNoSession) {
			t.Fatalf("bad token %q: %v", bad, err)
		}
	}
}

func TestLogout(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, _ := f.svc.SignIn(ctx, External{Provider: store.ProviderGoogle, Subject: "g"})
	a, _ := f.svc.NewSession(ctx, u.ID, store.ProviderGoogle)
	b, _ := f.svc.NewSession(ctx, u.ID, store.ProviderGoogle)

	_ = f.svc.Logout(ctx, a.Session.ID)

	if _, err := f.svc.Refresh(ctx, a.Refresh); !errors.Is(err, ErrNoSession) {
		t.Fatal("logout did not revoke")
	}

	if _, err := f.svc.Refresh(ctx, b.Refresh); err != nil {
		t.Fatal("logout revoked another session")
	}

	c, _ := f.svc.NewSession(ctx, u.ID, store.ProviderGoogle)
	_ = f.svc.LogoutAll(ctx, u.ID)

	if _, err := f.svc.Refresh(ctx, c.Refresh); !errors.Is(err, ErrNoSession) {
		t.Fatal("sign out everywhere left a session")
	}
}

func verifyURL(
	token string,
) string {
	return "https://login.keyforge.cards/email/verify?t=" + token
}

func tokenOf(m Message) string {
	i := strings.Index(m.Text, "?t=")
	rest := m.Text[i+3:]

	return rest[:strings.IndexAny(rest, "\n")]
}

func TestEmailLinks(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	req := EmailRequest{
		Email:     " Ada@Example.com ",
		Intent:    store.IntentLogin,
		Bind:      "bind-1",
		Return:    "https://keyforge.cards/",
		VerifyURL: verifyURL,
	}
	if err := f.svc.RequestEmail(ctx, req); err != nil {
		t.Fatal(err)
	}

	if len(f.mail.sent) != 1 || f.mail.sent[0].To != "ada@example.com" {
		t.Fatalf("sent %+v", f.mail.sent)
	}

	token := tokenOf(f.mail.sent[0])

	res, err := f.svc.ConsumeEmail(ctx, token, "bind-1")
	if err != nil || !res.Bound || res.Token.Email != "ada@example.com" {
		t.Fatalf("consume %+v %v", res, err)
	}

	// A replayed email token fails.
	if _, err := f.svc.ConsumeEmail(ctx, token, "bind-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("replay: %v", err)
	}

	// Another browser: valid, but not bound.
	_ = f.svc.RequestEmail(ctx, req)
	res, err = f.svc.ConsumeEmail(ctx, tokenOf(f.mail.sent[1]), "other-browser")

	if err != nil || res.Bound {
		t.Fatalf("other browser: %+v %v", res, err)
	}

	// An expired link fails.
	_ = f.svc.RequestEmail(ctx, req)
	*f.now = t0.Add(EmailTTL + time.Second)

	if _, err := f.svc.ConsumeEmail(
		ctx,
		tokenOf(f.mail.sent[2]),
		"bind-1",
	); !errors.Is(
		err,
		store.ErrNotFound,
	) {
		t.Fatalf("expired link: %v", err)
	}

	// A forged token fails.
	if _, err := f.svc.ConsumeEmail(
		ctx,
		seal.Token(),
		"bind-1",
	); !errors.Is(
		err,
		store.ErrNotFound,
	) {
		t.Fatal("forged token")
	}
}

func TestEmailLimitIsSilent(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	req := EmailRequest{
		Email:     "a@example.com",
		Intent:    store.IntentLogin,
		Return:    "https://keyforge.cards/",
		VerifyURL: verifyURL,
	}

	for range EmailPerWindow + 2 {
		if err := f.svc.RequestEmail(ctx, req); err != nil {
			t.Fatalf("a limited request must look the same: %v", err)
		}
	}

	if len(f.mail.sent) != EmailPerWindow {
		t.Fatalf("sent %d, want %d", len(f.mail.sent), EmailPerWindow)
	}

	if err := f.svc.RequestEmail(
		ctx,
		EmailRequest{Email: "not an email"},
	); !errors.Is(
		err,
		ErrBadEmail,
	) {
		t.Fatal("bad email accepted")
	}
}

func TestProfileExportDelete(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, _ := f.svc.SignIn(
		ctx,
		External{
			Provider:      store.ProviderGoogle,
			Subject:       "g",
			Email:         "a@example.com",
			EmailVerified: true,
		},
	)
	tok, _ := f.svc.NewSession(ctx, u.ID, store.ProviderGoogle)

	if u, _ := f.svc.SetUsername(ctx, u.ID, " New_Name "); u.Name != "New_Name" ||
		u.Username != "New_Name" {
		t.Fatalf("name %q, user name %q", u.Name, u.Username)
	}

	if _, err := f.svc.SetAvatar(ctx, u.ID, "mercy-sanctum"); !errors.Is(err, ErrUnknownCard) {
		t.Fatal("avatar without art accepted")
	}

	ex, err := f.svc.Export(ctx, u.ID)
	if err != nil || ex.User.ID != u.ID || len(ex.Identities) != 1 || len(ex.Sessions) != 1 ||
		ex.Identities[0].Email != "a@example.com" {
		t.Fatalf("export %+v %v", ex, err)
	}

	if err := f.svc.Delete(ctx, u.ID, u.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := f.svc.Profile(ctx, u.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("profile survived")
	}

	if _, err := f.svc.Refresh(ctx, tok.Refresh); !errors.Is(err, ErrNoSession) {
		t.Fatal("session survived the delete")
	}

	// A new sign-in with the same Google account makes a new account.
	again, _ := f.svc.SignIn(
		ctx,
		External{
			Provider:      store.ProviderGoogle,
			Subject:       "g",
			Email:         "a@example.com",
			EmailVerified: true,
		},
	)
	if again.ID == u.ID {
		t.Fatal("deleted account came back")
	}
}

func TestCleanNameAndEmail(t *testing.T) {
	if CleanName("") != DefaultName ||
		CleanName(strings.Repeat("é", 50)) != strings.Repeat("é", MaxNameRunes) {
		t.Fatal("clean name")
	}

	if CleanName("a\u202eb") != "ab" {
		t.Fatal("format characters must go")
	}

	for _, bad := range []string{"", "a", "a@b", "Ada <a@example.com>", "a b@example.com", "a@example.com\r\nBcc: x@y.z"} {
		if _, err := NormalizeEmail(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}

	if e, err := NormalizeEmail(" A@Example.COM "); err != nil || e != "a@example.com" {
		t.Fatal(e, err)
	}
}

func TestExtensionToken(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, _ := f.svc.SignIn(ctx, External{Provider: store.ProviderGoogle, Subject: "g", Name: "Ada"})
	web, _ := f.svc.NewSession(ctx, u.ID, store.ProviderGoogle)

	tok, err := f.svc.NewExtensionToken(ctx, web.Session)
	if err != nil {
		t.Fatal(err)
	}

	// The token works again and again: it does not rotate.
	for i := range 3 {
		*f.now = t0.Add(time.Duration(i) * time.Hour)

		access, got, err := f.svc.ExtensionAccess(ctx, tok)
		if err != nil || access == "" || got.ID != u.ID {
			t.Fatalf("use %d: %v", i, err)
		}
	}

	// Each use moves the expiry: a year after the last use it still works.
	*f.now = t0.Add(2*time.Hour + SessionLifetime - time.Minute)
	if _, _, err := f.svc.ExtensionAccess(ctx, tok); err != nil {
		t.Fatalf("a used token must last: %v", err)
	}

	// A browser refresh token is not an extension token.
	if _, _, err := f.svc.ExtensionAccess(ctx, web.Refresh); !errors.Is(err, ErrNoSession) {
		t.Fatalf("browser token: %v", err)
	}

	if err := f.svc.RevokeExtensionToken(ctx, tok); err != nil {
		t.Fatal(err)
	}

	if _, _, err := f.svc.ExtensionAccess(ctx, tok); !errors.Is(err, ErrNoSession) {
		t.Fatalf("revoked token: %v", err)
	}

	// Sign out everywhere also ends an extension session.
	tok2, _ := f.svc.NewExtensionToken(ctx, web.Session)
	_ = f.svc.LogoutAll(ctx, u.ID)

	if _, _, err := f.svc.ExtensionAccess(ctx, tok2); !errors.Is(err, ErrNoSession) {
		t.Fatalf("after sign out everywhere: %v", err)
	}
}
