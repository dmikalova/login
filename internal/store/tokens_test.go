package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func newToken(
	t *testing.T,
	s Store,
	userID, text string,
	created, expires time.Time,
) PersonalToken {
	t.Helper()

	p := PersonalToken{
		ID: NewID(), UserID: userID, Name: "Laptop", Scope: "tasks",
		CreatedAt: created, ExpiresAt: expires,
	}
	if err := s.CreatePersonalToken(context.Background(), p, hash(text)); err != nil {
		t.Fatal(err)
	}

	return p
}

func TestPersonalTokens(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, _ := newUser(t, s, ProviderGoogle, "g-pat", "pat@example.com", true)
			other, _ := newUser(t, s, ProviderGoogle, "g-pat2", "pat2@example.com", true)

			end := t0.Add(time.Hour)
			a := newToken(t, s, u.ID, "pat-a", t0, end)
			b := newToken(t, s, u.ID, "pat-b", t0.Add(time.Minute), t0.Add(48*time.Hour))
			c := newToken(t, s, other.ID, "pat-c", t0, end)

			list, err := s.PersonalTokens(ctx, u.ID)
			if err != nil || len(list) != 2 || list[0].ID != b.ID || list[1].ID != a.ID {
				t.Fatalf("list %+v, %v", list, err)
			}

			if got := list[1]; got.Name != "Laptop" || got.Scope != "tasks" ||
				!got.LastUsedAt.IsZero() || !got.ExpiresAt.Equal(end) || !got.CreatedAt.Equal(t0) {
				t.Fatalf("token %+v", got)
			}

			// A use sets only the time of the last use, and it can repeat.
			for _, at := range []time.Time{t0.Add(time.Minute), t0.Add(2 * time.Minute)} {
				got, err := s.UsePersonalToken(ctx, hash("pat-a"), at)
				if err != nil || got.ID != a.ID || got.UserID != u.ID ||
					!got.LastUsedAt.Equal(at) || !got.ExpiresAt.Equal(end) {
					t.Fatalf("use %+v, %v", got, err)
				}
			}

			if _, err := s.UsePersonalToken(ctx, hash("pat-a"), end); !errors.Is(err, ErrNotFound) {
				t.Errorf("use at the end: %v", err)
			}

			if _, err := s.UsePersonalToken(ctx, hash("no"), t0); !errors.Is(err, ErrNotFound) {
				t.Errorf("use of an unknown token: %v", err)
			}

			// A personal token is not a token of a session.
			if _, _, err := s.RotateRefresh(
				ctx, hash("pat-a"), hash("next"), t0, time.Second, time.Hour,
			); !errors.Is(err, ErrNotFound) {
				t.Errorf("refresh: %v", err)
			}

			for what, del := range map[string][2]string{
				"another user": {u.ID, c.ID}, "a bad ID": {u.ID, "x"}, "unknown": {u.ID, NewID()},
			} {
				if _, err := s.DeletePersonalToken(
					ctx,
					del[0],
					del[1],
				); !errors.Is(
					err,
					ErrNotFound,
				) {
					t.Errorf("revoke of %s: %v", what, err)
				}
			}

			if got, err := s.DeletePersonalToken(ctx, u.ID, a.ID); err != nil || got.ID != a.ID {
				t.Fatalf("revoke: %+v, %v", got, err)
			}

			if _, err := s.UsePersonalToken(ctx, hash("pat-a"), t0); !errors.Is(err, ErrNotFound) {
				t.Errorf("use after the revoke: %v", err)
			}

			if err := s.DeletePersonalTokens(ctx, u.ID); err != nil {
				t.Fatal(err)
			}

			if _, err := s.UsePersonalToken(ctx, hash("pat-b"), t0); !errors.Is(err, ErrNotFound) {
				t.Errorf("use after the revoke of all: %v", err)
			}

			if _, err := s.UsePersonalToken(ctx, hash("pat-c"), t0); err != nil {
				t.Errorf("the token of another user: %v", err)
			}

			// The delete of the user deletes the tokens.
			if err := s.DeleteUser(ctx, other.ID); err != nil {
				t.Fatal(err)
			}

			if _, err := s.UsePersonalToken(ctx, hash("pat-c"), t0); !errors.Is(err, ErrNotFound) {
				t.Errorf("use after the delete of the user: %v", err)
			}

			if err := s.CreatePersonalToken(ctx, PersonalToken{
				ID: NewID(), UserID: other.ID, CreatedAt: t0, ExpiresAt: end,
			}, hash("pat-d")); !errors.Is(err, ErrNotFound) {
				t.Errorf("a token of an unknown user: %v", err)
			}
		})
	}
}

// TestPersonalTokenCleanup checks that an expired token stays on the list for
// PersonalTokenRetention.
func TestPersonalTokenCleanup(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, _ := newUser(t, s, ProviderGoogle, "g-patc", "patc@example.com", true)
			newToken(t, s, u.ID, "pat-e", t0, t0.Add(time.Hour))

			if err := s.Cleanup(ctx, t0.Add(PersonalTokenRetention)); err != nil {
				t.Fatal(err)
			}

			if l, _ := s.PersonalTokens(ctx, u.ID); len(l) != 1 {
				t.Errorf("%d tokens in the retention", len(l))
			}

			if err := s.Cleanup(ctx, t0.Add(PersonalTokenRetention+2*time.Hour)); err != nil {
				t.Fatal(err)
			}

			if l, _ := s.PersonalTokens(ctx, u.ID); len(l) != 0 {
				t.Errorf("%d tokens after the retention", len(l))
			}
		})
	}
}

// TestPersonalTokenWithoutEnd checks that a zero ExpiresAt is no end, and not
// an end in the past.
func TestPersonalTokenWithoutEnd(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, _ := newUser(t, s, ProviderGoogle, "g-patn", "patn@example.com", true)
			made := newToken(t, s, u.ID, "pat-n", t0, time.Time{})
			later := t0.AddDate(50, 0, 0)

			if made.Ended(later) {
				t.Error("the token ended")
			}

			if err := s.Cleanup(ctx, later); err != nil {
				t.Fatal(err)
			}

			got, err := s.UsePersonalToken(ctx, hash("pat-n"), later)
			if err != nil || !got.ExpiresAt.IsZero() || !got.LastUsedAt.Equal(later) {
				t.Fatalf("use %+v, %v", got, err)
			}

			l, err := s.PersonalTokens(ctx, u.ID)
			if err != nil || len(l) != 1 || !l[0].ExpiresAt.IsZero() {
				t.Fatalf("list %+v, %v", l, err)
			}

			if got, err := s.DeletePersonalToken(ctx, u.ID, made.ID); err != nil ||
				!got.ExpiresAt.IsZero() {
				t.Fatalf("revoke %+v, %v", got, err)
			}

			if _, err := s.UsePersonalToken(
				ctx,
				hash("pat-n"),
				later,
			); !errors.Is(
				err,
				ErrNotFound,
			) {
				t.Errorf("use after the revoke: %v", err)
			}
		})
	}
}

// TestPersonalTokenSameID checks that one ID makes one token.
func TestPersonalTokenSameID(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, _ := newUser(t, s, ProviderGoogle, "g-pati", "pati@example.com", true)
			made := newToken(t, s, u.ID, "pat-1", t0, t0.Add(time.Hour))

			if err := s.CreatePersonalToken(
				ctx,
				made,
				hash("pat-2"),
			); !errors.Is(
				err,
				ErrConflict,
			) {
				t.Errorf("the same ID again: %v", err)
			}

			if _, err := s.UsePersonalToken(ctx, hash("pat-2"), t0); !errors.Is(err, ErrNotFound) {
				t.Errorf("use of the second text: %v", err)
			}
		})
	}
}
