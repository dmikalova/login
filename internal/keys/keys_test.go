package keys

import (
	"context"
	"testing"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/store"
)

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func manager(t *testing.T, s *store.Memory, now *time.Time) *Manager {
	t.Helper()

	ring, err := seal.New("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}

	return New(s, ring, func() time.Time { return *now })
}

func TestRotation(t *testing.T) {
	s := store.NewMemory()
	now := t0
	m := manager(t, s, &now)

	if err := m.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	first := m.ActiveKID()
	if first == "" || len(m.JWKS().Keys) != 1 {
		t.Fatal("a fresh install must have one active key")
	}

	tok, err := m.Sign(
		&client.Claims{
			Issuer:   "i",
			Audience: "a",
			Subject:  "s",
			Session:  "x",
			IssuedAt: now.Unix(),
			Expires:  now.Add(time.Minute).Unix(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	v := &client.Verifier{Keys: m, Issuer: "i", Audience: "a", Now: func() time.Time { return now }}
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatal(err)
	}

	// After 31 days a new key appears, but the old one signs until the new
	// one is 2 hours old.
	now = t0.Add(31 * 24 * time.Hour)
	if err := m.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	if len(m.JWKS().Keys) != 2 || m.ActiveKID() != first {
		t.Fatalf("keys %d, active %s", len(m.JWKS().Keys), m.ActiveKID())
	}

	now = now.Add(Activation)
	_ = m.Refresh(context.Background())

	if m.ActiveKID() == first {
		t.Fatal("the new key did not become active")
	}

	// A second manager (another instance) reads the same keys.
	other := manager(t, s, &now)
	if err := other.Refresh(
		context.Background(),
	); err != nil ||
		other.ActiveKID() != m.ActiveKID() {
		t.Fatalf("other instance: %v %s", err, other.ActiveKID())
	}

	// After 45 days the first key leaves the JWKS.
	now = t0.Add(46 * 24 * time.Hour)
	_ = m.Refresh(context.Background())

	if _, err := m.Key(context.Background(), first); err == nil {
		t.Fatal("old key still published")
	}
}

func TestWrongKEK(t *testing.T) {
	s := store.NewMemory()
	now := t0

	if err := manager(t, s, &now).Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	ring, _ := seal.New("another key encryption key 32 bytes!")
	if err := New(
		s,
		ring,
		func() time.Time { return now },
	).Refresh(context.Background()); err == nil {
		t.Fatal("a wrong KEK opened the keys")
	}
}
