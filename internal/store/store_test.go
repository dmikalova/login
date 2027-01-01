package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"os"
	"slices"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func hash(s string) []byte {
	h := sha256.Sum256([]byte(s))

	return h[:]
}

// stores returns the stores to test: Memory, and Postgres when
// LOGIN_TEST_DATABASE_URL names a database with db/schema.hcl applied.
func stores(t *testing.T) map[string]Store {
	t.Helper()

	out := map[string]Store{"memory": NewMemory()}

	if url := os.Getenv("LOGIN_TEST_DATABASE_URL"); url != "" {
		p, err := Open(context.Background(), url)
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(p.Close)

		for _, table := range []string{"users", "email_tokens", "pow_spent", "signing_keys", "audit_log", "daily_counts", "visit_salts", "page_views", "query_errors", "inbox_items", "site_deletes", "discord_guilds", "personal_tokens"} {
			if _, err := p.pool.Exec(context.Background(), "DELETE FROM login."+table); err != nil {
				t.Fatal(err)
			}
		}

		out["postgres"] = p
	}

	return out
}

func newUser(
	t *testing.T,
	s Store,
	provider, subject, email string,
	verified bool,
) (User, Identity) {
	t.Helper()

	u, id, err := s.CreateUser(
		context.Background(),
		User{Name: "Ada", AvatarCrop: 1, CreatedAt: t0, UpdatedAt: t0},
		Identity{
			Provider:      provider,
			Subject:       subject,
			Email:         email,
			EmailVerified: verified,
			CreatedAt:     t0,
			LastUsedAt:    t0,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	return u, id
}

func TestUsersAndIdentities(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, first := newUser(t, s, ProviderGoogle, "g-1", "ada@example.com", true)

			got, err := s.IdentityBySubject(ctx, ProviderGoogle, "g-1")
			if err != nil || got.UserID != u.ID || !got.EmailVerified {
				t.Fatalf("identity %+v, %v", got, err)
			}

			if _, _, err := s.CreateUser(
				ctx,
				User{Name: "B", CreatedAt: t0, UpdatedAt: t0},
				Identity{
					Provider:   ProviderGoogle,
					Subject:    "g-1",
					CreatedAt:  t0,
					LastUsedAt: t0,
				},
			); !errors.Is(err, ErrConflict) {
				t.Fatalf("duplicate subject: %v", err)
			}

			ids, err := s.UsersWithVerifiedEmail(ctx, "ada@example.com")
			if err != nil || len(ids) != 1 || ids[0] != u.ID {
				t.Fatalf("verified email users %v, %v", ids, err)
			}

			// An unverified email never matches.
			newUser(t, s, ProviderDiscord, "d-9", "eve@example.com", false)

			if ids, _ := s.UsersWithVerifiedEmail(ctx, "eve@example.com"); len(ids) != 0 {
				t.Fatalf("unverified email matched %v", ids)
			}

			if err := s.DeleteIdentity(ctx, u.ID, first.ID); !errors.Is(err, ErrLastIdentity) {
				t.Fatalf("delete last identity: %v", err)
			}

			second, err := s.AddIdentity(
				ctx,
				Identity{
					UserID:     u.ID,
					Provider:   ProviderDiscord,
					Subject:    "d-1",
					CreatedAt:  t0,
					LastUsedAt: t0,
				},
			)
			if err != nil {
				t.Fatal(err)
			}

			if _, err := s.AddIdentity(
				ctx,
				Identity{
					UserID:     u.ID,
					Provider:   ProviderDiscord,
					Subject:    "d-1",
					CreatedAt:  t0,
					LastUsedAt: t0,
				},
			); !errors.Is(
				err,
				ErrConflict,
			) {
				t.Fatalf("add duplicate: %v", err)
			}

			if err := s.DeleteIdentity(
				ctx,
				"00000000-0000-4000-8000-000000000000",
				second.ID,
			); !errors.Is(
				err,
				ErrNotFound,
			) {
				t.Fatalf("delete the identity of another user: %v", err)
			}

			if err := s.DeleteIdentity(ctx, u.ID, second.ID); err != nil {
				t.Fatal(err)
			}

			found, err := s.FindUsers(ctx, "ADA@example.com")
			if err != nil || len(found) != 1 {
				t.Fatalf("find by email: %v %v", found, err)
			}

			u.Name, u.AvatarCard = "Ada L", "card-1"
			if err := s.UpdateUser(ctx, u); err != nil {
				t.Fatal(err)
			}

			if got, _ := s.User(ctx, u.ID); got.Name != "Ada L" || got.AvatarCard != "card-1" {
				t.Fatalf("updated user %+v", got)
			}
		})
	}
}

func newSession(t *testing.T, s Store, userID, refresh string) Session {
	t.Helper()

	sess := Session{
		ID:         NewID(),
		UserID:     userID,
		Provider:   ProviderGoogle,
		AuthTime:   t0,
		CreatedAt:  t0,
		LastUsedAt: t0,
		ExpiresAt:  t0.Add(time.Hour),
	}
	if err := s.CreateSession(context.Background(), sess, hash(refresh)); err != nil {
		t.Fatal(err)
	}

	return sess
}

func TestRefreshRotation(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, _ := newUser(t, s, ProviderGoogle, "g-r", "", false)
			sess := newSession(t, s, u.ID, "r1")
			now := t0.Add(time.Minute)

			got, rot, err := s.RotateRefresh(
				ctx,
				hash("r1"),
				hash("r2"),
				now,
				10*time.Second,
				24*time.Hour,
			)
			if err != nil || rot != Rotated || !got.ExpiresAt.Equal(now.Add(24*time.Hour)) {
				t.Fatalf("rotate: %v %v %+v", rot, err, got)
			}

			// Two tabs at once, or a lost answer: the second use inside the
			// grace time gives a second successor.
			if _, rot, err := s.RotateRefresh(
				ctx,
				hash("r1"),
				hash("r3"),
				now.Add(5*time.Second),
				10*time.Second,
				24*time.Hour,
			); err != nil ||
				rot != Raced {
				t.Fatalf("race: %v %v", rot, err)
			}

			if _, rot, err := s.RotateRefresh(
				ctx,
				hash("r3"),
				hash("r3b"),
				now.Add(6*time.Second),
				10*time.Second,
				24*time.Hour,
			); err != nil ||
				rot != Rotated {
				t.Fatalf("second successor: %v %v", rot, err)
			}

			// A reuse after the grace time revokes the session.
			if _, _, err := s.RotateRefresh(
				ctx,
				hash("r1"),
				hash("r4"),
				now.Add(time.Minute),
				10*time.Second,
				24*time.Hour,
			); !errors.Is(
				err,
				ErrReused,
			) {
				t.Fatalf("reuse: %v", err)
			}

			if got, _ := s.Session(ctx, sess.ID); got.RevokedAt.IsZero() {
				t.Fatal("reuse did not revoke the session")
			}

			// The newest token is dead too, because the session is revoked.
			if _, _, err := s.RotateRefresh(
				ctx,
				hash("r2"),
				hash("r5"),
				now.Add(2*time.Minute),
				10*time.Second,
				24*time.Hour,
			); !errors.Is(
				err,
				ErrNotFound,
			) {
				t.Fatalf("token of a revoked session: %v", err)
			}

			if _, _, err := s.RotateRefresh(
				ctx,
				hash("unknown"),
				hash("r6"),
				now,
				10*time.Second,
				24*time.Hour,
			); !errors.Is(
				err,
				ErrNotFound,
			) {
				t.Fatalf("unknown token: %v", err)
			}

			// An expired session refuses its token.
			newSession(t, s, u.ID, "old")

			if _, _, err := s.RotateRefresh(
				ctx,
				hash("old"),
				hash("r7"),
				t0.Add(2*time.Hour),
				10*time.Second,
				24*time.Hour,
			); !errors.Is(
				err,
				ErrNotFound,
			) {
				t.Fatalf("expired session: %v", err)
			}

			// Sign out everywhere.
			s3 := newSession(t, s, u.ID, "r8")
			if err := s.RevokeUserSessions(ctx, u.ID, now); err != nil {
				t.Fatal(err)
			}

			if got, _ := s.Session(ctx, s3.ID); got.Active(now) {
				t.Fatal("session survived sign out everywhere")
			}
		})
	}
}

func TestUseLongToken(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, _ := newUser(t, s, ProviderGoogle, "g-l", "", false)
			web := newSession(t, s, u.ID, "web")

			ext := Session{
				ID:         NewID(),
				UserID:     u.ID,
				Provider:   "extension",
				AuthTime:   t0,
				CreatedAt:  t0,
				LastUsedAt: t0,
				ExpiresAt:  t0.Add(time.Hour),
			}
			if err := s.CreateSession(ctx, ext, hash("ext")); err != nil {
				t.Fatal(err)
			}

			now := t0.Add(30 * time.Minute)

			got, err := s.UseLongToken(ctx, hash("ext"), "extension", now, 24*time.Hour)
			if err != nil || got.ID != ext.ID || !got.ExpiresAt.Equal(now.Add(24*time.Hour)) ||
				!got.LastUsedAt.Equal(now) {
				t.Fatalf("use: %v %+v", err, got)
			}

			// The token does not rotate: a second use works.
			if _, err := s.UseLongToken(
				ctx,
				hash("ext"),
				"extension",
				now.Add(time.Hour),
				24*time.Hour,
			); err != nil {
				t.Fatalf("second use: %v", err)
			}

			if _, err := s.UseLongToken(
				ctx,
				hash("web"),
				"extension",
				now,
				24*time.Hour,
			); !errors.Is(
				err,
				ErrNotFound,
			) {
				t.Fatalf("browser token: %v", err)
			}

			if got, _ := s.Session(ctx, web.ID); !got.ExpiresAt.Equal(web.ExpiresAt) {
				t.Fatal("a refused use changed the browser session")
			}

			if _, err := s.UseLongToken(
				ctx,
				hash("ext"),
				"extension",
				now.Add(30*time.Hour),
				24*time.Hour,
			); !errors.Is(
				err,
				ErrNotFound,
			) {
				t.Fatalf("expired: %v", err)
			}

			if err := s.RevokeSession(ctx, ext.ID, now); err != nil {
				t.Fatal(err)
			}

			if _, err := s.UseLongToken(
				ctx,
				hash("ext"),
				"extension",
				now.Add(time.Hour),
				24*time.Hour,
			); !errors.Is(
				err,
				ErrNotFound,
			) {
				t.Fatalf("revoked: %v", err)
			}
		})
	}
}

func TestEmailTokensAndChallenges(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			tok := EmailToken{
				Hash:      hash("e1"),
				Email:     "ada@example.com",
				Intent:    IntentLogin,
				BindHash:  hash("b"),
				ReturnURL: "https://keyforge.cards/",
				CreatedAt: t0,
				ExpiresAt: t0.Add(15 * time.Minute),
			}

			if err := s.CreateEmailToken(ctx, tok); err != nil {
				t.Fatal(err)
			}

			if n, _ := s.CountEmailTokens(ctx, "ada@example.com", t0.Add(-time.Minute)); n != 1 {
				t.Fatalf("count = %d", n)
			}

			got, err := s.ConsumeEmailToken(ctx, hash("e1"), t0.Add(time.Minute))
			if err != nil || got.Email != "ada@example.com" ||
				string(got.BindHash) != string(hash("b")) {
				t.Fatalf("consume: %+v %v", got, err)
			}

			if _, err := s.ConsumeEmailToken(
				ctx,
				hash("e1"),
				t0.Add(2*time.Minute),
			); !errors.Is(
				err,
				ErrNotFound,
			) {
				t.Fatalf("replayed email token: %v", err)
			}

			tok.Hash = hash("e2")
			_ = s.CreateEmailToken(ctx, tok)

			if _, err := s.ConsumeEmailToken(
				ctx,
				hash("e2"),
				t0.Add(16*time.Minute),
			); !errors.Is(
				err,
				ErrNotFound,
			) {
				t.Fatalf("expired email token: %v", err)
			}

			ok, err := s.SpendChallenge(ctx, hash("c"), t0.Add(time.Hour))
			if err != nil || !ok {
				t.Fatalf("spend: %v %v", ok, err)
			}

			if ok, _ := s.SpendChallenge(ctx, hash("c"), t0.Add(time.Hour)); ok {
				t.Fatal("challenge spent twice")
			}

			if err := s.Cleanup(ctx, t0.Add(48*time.Hour)); err != nil {
				t.Fatal(err)
			}

			if n, _ := s.CountEmailTokens(ctx, "ada@example.com", t0.Add(-time.Minute)); n != 0 {
				t.Fatalf("cleanup left %d tokens", n)
			}
		})
	}
}

func TestDeleteUser(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, _ := newUser(t, s, ProviderEmail, "del@example.com", "del@example.com", true)
			sess := newSession(t, s, u.ID, "d1")
			_ = s.CreateEmailToken(
				ctx,
				EmailToken{Hash: hash("de"), Email: "del@example.com", Intent: IntentLogin,
					ReturnURL: "x", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)},
			)

			if err := s.DeleteUser(ctx, u.ID); err != nil {
				t.Fatal(err)
			}

			if _, err := s.User(ctx, u.ID); !errors.Is(err, ErrNotFound) {
				t.Fatal("user survived")
			}

			if _, err := s.Session(ctx, sess.ID); !errors.Is(err, ErrNotFound) {
				t.Fatal("session survived")
			}

			if _, err := s.IdentityBySubject(
				ctx,
				ProviderEmail,
				"del@example.com",
			); !errors.Is(
				err,
				ErrNotFound,
			) {
				t.Fatal("identity survived")
			}

			if n, _ := s.CountEmailTokens(ctx, "del@example.com", t0.Add(-time.Hour)); n != 0 {
				t.Fatal("email token survived")
			}
		})
	}
}

func TestKeysAuditCounts(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			_ = s.AddSigningKey(
				ctx,
				SigningKey{Kid: "a", Public: []byte{1}, PrivateEnc: []byte{2}, CreatedAt: t0},
			)
			_ = s.AddSigningKey(
				ctx,
				SigningKey{
					Kid:        "b",
					Public:     []byte{1},
					PrivateEnc: []byte{2},
					CreatedAt:  t0.Add(time.Hour),
				},
			)

			keys, err := s.SigningKeys(ctx)
			if err != nil || len(keys) != 2 || keys[0].Kid != "b" {
				t.Fatalf("keys %+v %v", keys, err)
			}

			_ = s.DeleteSigningKeysBefore(ctx, t0.Add(time.Minute))

			if keys, _ := s.SigningKeys(ctx); len(keys) != 1 {
				t.Fatalf("keys after delete: %d", len(keys))
			}

			target := NewID()
			if err := s.Audit(
				ctx,
				AuditEntry{At: t0, ActorID: NewID(), Action: "user.delete", TargetID: target,
					Detail: map[string]string{"why": "request"}},
			); err != nil {
				t.Fatal(err)
			}

			got, err := s.AuditFor(ctx, target)
			if err != nil || len(got) != 1 || got[0].Detail["why"] != "request" {
				t.Fatalf("audit %+v %v", got, err)
			}

			_ = s.CountEvent(ctx, t0, ProviderGoogle, KindSignIn)
			_ = s.CountEvent(ctx, t0.Add(time.Hour), ProviderGoogle, KindSignIn)

			counts, err := s.DailyCounts(ctx, t0.Add(-24*time.Hour))
			if err != nil || len(counts) != 1 || counts[0].Count != 2 {
				t.Fatalf("counts %+v %v", counts, err)
			}
		})
	}
}

func TestDomainAudit(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()

			for _, e := range []AuditEntry{
				{Action: "a"},
				{Action: "b", Detail: map[string]string{AuditDomain: "mklv.tech"}},
				{Action: "c", Detail: map[string]string{"why": "request"}},
				{Action: "d", Detail: map[string]string{AuditDomain: "mklv.tech"}},
			} {
				e.At = t0
				if err := s.Audit(ctx, e); err != nil {
					t.Fatal(err)
				}
			}

			for _, test := range []struct {
				domain string
				limit  int
				want   string
			}{
				{"", 10, "ca"}, {"mklv.tech", 10, "db"}, {"mklv.tech", 1, "d"}, {"other", 10, ""},
			} {
				got, err := s.DomainAudit(ctx, test.domain, test.limit)
				if err != nil {
					t.Fatal(err)
				}

				actions := ""
				for _, e := range got {
					actions += e.Action
				}

				if actions != test.want {
					t.Errorf("%q: %q, want %q", test.domain, actions, test.want)
				}
			}
		})
	}
}

func TestPageViews(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()

			salt, err := s.VisitSalt(ctx, t0, []byte("first"))
			if err != nil || string(salt) != "first" {
				t.Fatalf("salt %q %v", salt, err)
			}

			// A second instance gets the stored salt, not its own.
			if salt, _ := s.VisitSalt(
				ctx,
				t0.Add(time.Hour),
				[]byte("second"),
			); string(
				salt,
			) != "first" {
				t.Fatalf("second salt %q", salt)
			}

			anon, user := []byte("anon"), []byte("user")
			gallery := "gallery.keyforge.cards"

			for _, path := range []string{"/", "/card/troll", "/card/troll"} {
				if err := s.RecordView(
					ctx,
					PageView{Day: t0, Visitor: anon, Site: gallery, Path: path},
					nil,
				); err != nil {
					t.Fatal(err)
				}
			}

			// The sign-in moves the views of the anonymous key to the user.
			if err := s.RecordView(
				ctx,
				PageView{Day: t0, Visitor: user, Site: gallery, Path: "/", SignedIn: true},
				anon,
			); err != nil {
				t.Fatal(err)
			}

			rows, err := s.PageViews(ctx, t0)
			if err != nil {
				t.Fatal(err)
			}

			got := map[string]int{}

			for _, r := range rows {
				if string(r.Visitor) != "user" || !r.SignedIn {
					t.Fatalf("row not folded: %+v", r)
				}

				got[r.Path] = r.Views
			}

			if len(got) != 2 || got["/"] != 2 || got["/card/troll"] != 2 {
				t.Fatalf("views %v", got)
			}

			// The salt goes when its day ends; the views stay.
			if err := s.Cleanup(ctx, t0.Add(24*time.Hour)); err != nil {
				t.Fatal(err)
			}

			if salt, _ := s.VisitSalt(ctx, t0, []byte("new")); string(salt) != "new" {
				t.Fatalf("salt after cleanup %q", salt)
			}

			if rows, _ := s.PageViews(ctx, t0); len(rows) != 2 {
				t.Fatalf("views after cleanup: %d", len(rows))
			}

			if err := s.Cleanup(ctx, t0.Add(PageViewRetention+48*time.Hour)); err != nil {
				t.Fatal(err)
			}

			if rows, _ := s.PageViews(ctx, t0); len(rows) != 0 {
				t.Fatalf("views after retention: %d", len(rows))
			}
		})
	}
}

func TestNewID(t *testing.T) {
	id := NewID()
	if !validID(id) || id[14] != '4' {
		t.Fatalf("id %q", id)
	}

	if validID("not-a-uuid") || validID("00000000-0000-4000-8000-00000000000G") {
		t.Fatal("validID accepted a bad ID")
	}
}

func TestUsernames(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			ada, _ := newUser(t, s, ProviderGoogle, "un-ada", "", false)
			bob, _ := newUser(t, s, ProviderGoogle, "un-bob", "", false)

			ada.Username = "AdaL"
			if err := s.UpdateUser(ctx, ada); err != nil {
				t.Fatal(err)
			}

			if got, _ := s.User(ctx, ada.ID); got.Username != "AdaL" {
				t.Fatalf("user name %q", got.Username)
			}

			bob.Username = "adal"
			if err := s.UpdateUser(ctx, bob); !errors.Is(err, ErrUsernameTaken) {
				t.Fatalf("another case of a taken name: %v", err)
			}

			bob.Username = ""
			if err := s.UpdateUser(ctx, bob); err != nil {
				t.Fatalf("no user name: %v", err)
			}

			if got, _ := s.User(ctx, bob.ID); got.Username != "" {
				t.Fatalf("user name %q", got.Username)
			}
		})
	}
}

func TestPageViewNotFound(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			anon, user := []byte("anon-404"), []byte("user-404")
			site := "decks.keyforge.cards"

			for _, v := range []PageView{
				{Day: t0, Visitor: anon, Site: site, Path: "/nope", NotFound: true},
				{Day: t0, Visitor: anon, Site: site, Path: "/"},
			} {
				if err := s.RecordView(ctx, v, nil); err != nil {
					t.Fatal(err)
				}
			}

			// The fold keeps the mark of a 404 row.
			if err := s.RecordView(
				ctx,
				PageView{Day: t0, Visitor: user, Site: site, Path: "/", SignedIn: true},
				anon,
			); err != nil {
				t.Fatal(err)
			}

			rows, err := s.PageViews(ctx, t0)
			if err != nil {
				t.Fatal(err)
			}

			marks := map[string]bool{}

			for _, r := range rows {
				if r.Site == site {
					marks[r.Path] = r.NotFound
				}
			}

			if len(marks) != 2 || !marks["/nope"] || marks["/"] {
				t.Fatalf("marks %v", marks)
			}
		})
	}
}

func TestRoles(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, _ := newUser(t, s, ProviderGoogle, "g-roles", "roles@example.com", true)

			if err := s.SetRoles(ctx, u.ID, []string{"b", "a", "b"}); err != nil {
				t.Fatal(err)
			}

			got, err := s.User(ctx, u.ID)
			if err != nil || !slices.Equal(got.Roles, []string{"a", "b"}) {
				t.Fatalf("roles %v, %v", got.Roles, err)
			}

			// A profile update keeps the roles.
			got.Roles, got.Name = nil, "New name"
			if err := s.UpdateUser(ctx, got); err != nil {
				t.Fatal(err)
			}

			if got, _ = s.User(ctx, u.ID); !slices.Equal(got.Roles, []string{"a", "b"}) {
				t.Fatalf("roles after an update %v", got.Roles)
			}

			with, err := s.UsersWithRole(ctx, "a")
			if err != nil || len(with) != 1 || with[0].ID != u.ID {
				t.Fatalf("users with the role %v, %v", with, err)
			}

			if with, _ := s.UsersWithRole(ctx, "c"); len(with) != 0 {
				t.Fatalf("users with no role %v", with)
			}

			if err := s.SetRoles(ctx, u.ID, nil); err != nil {
				t.Fatal(err)
			}

			if got, _ = s.User(ctx, u.ID); len(got.Roles) != 0 {
				t.Fatalf("roles after a clear %v", got.Roles)
			}

			if err := s.SetRoles(ctx, NewID(), []string{"a"}); !errors.Is(err, ErrNotFound) {
				t.Fatalf("unknown user: %v", err)
			}
		})
	}
}

func TestFindUsersByUsername(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, _ := newUser(t, s, ProviderGoogle, "g-find", "find@example.com", true)
			u.Username = "Ada_Lovelace"

			if err := s.UpdateUser(ctx, u); err != nil {
				t.Fatal(err)
			}

			got, err := s.FindUsers(ctx, "ada_lovelace")
			if err != nil || len(got) != 1 || got[0].ID != u.ID {
				t.Fatalf("by user name %v, %v", got, err)
			}
		})
	}
}

func TestSettings(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, _ := newUser(t, s, ProviderGoogle, "g-settings", "settings@example.com", true)

			if got, err := s.User(ctx, u.ID); err != nil || len(got.Settings) != 0 {
				t.Fatalf("new user settings %v, %v", got.Settings, err)
			}

			for _, kv := range [][2]string{{"theme", "dis"}, {"gallery.intro", "seen"}, {"theme", "mars"}} {
				if err := s.SetSetting(ctx, u.ID, kv[0], kv[1]); err != nil {
					t.Fatal(err)
				}
			}

			want := map[string]string{"theme": "mars", "gallery.intro": "seen"}
			got, err := s.User(ctx, u.ID)
			if err != nil || !maps.Equal(got.Settings, want) {
				t.Fatalf("settings %v, %v", got.Settings, err)
			}

			// A profile update keeps the settings.
			got.Settings, got.Name = nil, "New name"
			if err := s.UpdateUser(ctx, got); err != nil {
				t.Fatal(err)
			}

			if got, _ = s.User(ctx, u.ID); !maps.Equal(got.Settings, want) {
				t.Fatalf("settings after an update %v", got.Settings)
			}

			if err := s.SetSetting(ctx, u.ID, "theme", ""); err != nil {
				t.Fatal(err)
			}

			if got, _ = s.User(
				ctx,
				u.ID,
			); !maps.Equal(
				got.Settings,
				map[string]string{"gallery.intro": "seen"},
			) {
				t.Fatalf("settings after a remove %v", got.Settings)
			}

			if err := s.SetSetting(ctx, NewID(), "theme", "dis"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("unknown user: %v", err)
			}
		})
	}
}

func TestRenameRoles(t *testing.T) {
	p, ok := stores(t)["postgres"].(*Postgres)
	if !ok {
		t.Skip("no LOGIN_TEST_DATABASE_URL")
	}

	ctx := context.Background()
	u, _ := newUser(t, p, ProviderGoogle, "g-rename", "rename@example.com", true)

	if err := p.SetRoles(
		ctx,
		u.ID,
		[]string{
			"rulings-judge",
			"codex-judge",
			"rulings-agentic",
			"codex-editor-timing-chart",
			"x",
		},
	); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := p.renameRoles(ctx); err != nil {
			t.Fatal(err)
		}
	}

	got, err := p.User(ctx, u.ID)
	if want := []string{
		"codex-editor-timing",
		"codex-judge",
		"codex-judge-agentic",
		"x",
	}; err != nil ||
		!slices.Equal(got.Roles, want) {
		t.Errorf("roles %v, %v, want %v", got.Roles, err, want)
	}
}
