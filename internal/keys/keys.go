// Package keys keeps the access token signing keys: Ed25519 keys in the
// store, with the private key sealed by the KEK.
//
// Rotation:
//
//   - A key signs for RotateAfter (30 days). Then Refresh makes a new key.
//   - A new key is in the JWKS for Activation (2 hours) before it signs, so
//     every instance and every site cache knows it first. A fresh install
//     with no key uses its first key at once.
//   - A key stays in the JWKS for PublishFor (45 days) after it is made, so
//     the tokens of the old key stay valid until they expire.
//   - Refresh deletes a key after DeleteAfter (90 days).
package keys

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/store"
)

// The rotation times.
const (
	RotateAfter = 30 * 24 * time.Hour
	Activation  = 2 * time.Hour
	PublishFor  = 45 * 24 * time.Hour
	DeleteAfter = 90 * 24 * time.Hour
	// ReloadEvery is the time between two calls of Refresh in Run.
	ReloadEvery = 30 * time.Minute
)

// Store is the part of store.Store that Manager uses.
type Store interface {
	SigningKeys(ctx context.Context) ([]store.SigningKey, error)
	AddSigningKey(ctx context.Context, k store.SigningKey) error
	DeleteSigningKeysBefore(ctx context.Context, t time.Time) error
}

type key struct {
	kid     string
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	created time.Time
}

// Manager signs access tokens and serves the public keys.
type Manager struct {
	store Store
	ring  *seal.Keyring
	now   func() time.Time

	mu        sync.RWMutex
	active    *key
	published []key
	loaded    time.Time
}

// New returns a Manager. Call Refresh before the first use.
func New(s Store, ring *seal.Keyring, now func() time.Time) *Manager {
	if now == nil {
		now = time.Now
	}

	return &Manager{store: s, ring: ring, now: now}
}

// Refresh reads the keys, makes a new key when the newest is older than
// RotateAfter, and deletes the keys older than DeleteAfter.
func (m *Manager) Refresh(ctx context.Context) error {
	now := m.now()

	rows, err := m.store.SigningKeys(ctx)
	if err != nil {
		return fmt.Errorf("read the signing keys: %w", err)
	}

	if len(rows) == 0 || now.Sub(rows[0].CreatedAt) > RotateAfter {
		k, err := m.generate(ctx, now)
		if err != nil {
			return err
		}

		rows = append([]store.SigningKey{k}, rows...)
	}

	var published []key

	for _, r := range rows {
		if now.Sub(r.CreatedAt) > PublishFor {
			continue
		}

		priv, err := m.ring.Open(seal.PurposeSigningKey, r.PrivateEnc, []byte(r.Kid))
		if err != nil || len(priv) != ed25519.SeedSize {
			return fmt.Errorf("open signing key %s: %w", r.Kid, seal.ErrOpen)
		}

		pk := ed25519.NewKeyFromSeed(priv)
		published = append(
			published,
			key{
				kid:     r.Kid,
				pub:     ed25519.PublicKey(pk[ed25519.SeedSize:]),
				priv:    pk,
				created: r.CreatedAt,
			},
		)
	}

	if len(published) == 0 {
		return errors.New("no signing key")
	}

	active := &published[0]

	for i := range published {
		if now.Sub(published[i].created) >= Activation {
			active = &published[i]

			break
		}
	}

	// A fresh install has one key: use it at once.
	if len(published) == 1 {
		active = &published[0]
	}

	m.mu.Lock()
	m.active, m.published, m.loaded = active, published, now
	m.mu.Unlock()

	return m.store.DeleteSigningKeysBefore(ctx, now.Add(-DeleteAfter))
}

func (m *Manager) generate(ctx context.Context, now time.Time) (store.SigningKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return store.SigningKey{}, err
	}

	id := make([]byte, 8)
	_, _ = rand.Read(id)
	kid := now.UTC().Format("20060102") + "-" + hex.EncodeToString(id)

	k := store.SigningKey{
		Kid:        kid,
		Public:     pub,
		PrivateEnc: m.ring.Seal(seal.PurposeSigningKey, priv.Seed(), []byte(kid)),
		CreatedAt:  now,
	}

	if err := m.store.AddSigningKey(ctx, k); err != nil {
		return store.SigningKey{}, fmt.Errorf("store a new signing key: %w", err)
	}

	return k, nil
}

// Run calls Refresh every ReloadEvery until ctx ends. An error keeps the
// keys that it has.
func (m *Manager) Run(ctx context.Context, onErr func(error)) {
	t := time.NewTicker(ReloadEvery)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.Refresh(ctx); err != nil && onErr != nil {
				onErr(err)
			}
		}
	}
}

// Sign signs the claims of a session with the active key.
func (m *Manager) Sign(c *client.Claims) (string, error) {
	k, err := m.signer()
	if err != nil {
		return "", err
	}

	return client.Sign(k.priv, k.kid, c)
}

// SignScoped signs the claims of a personal token with the active key.
func (m *Manager) SignScoped(c *client.ScopedClaims) (string, error) {
	k, err := m.signer()
	if err != nil {
		return "", err
	}

	return client.SignScoped(k.priv, k.kid, c)
}

func (m *Manager) signer() (*key, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.active == nil {
		return nil, errors.New("no signing key loaded")
	}

	return m.active, nil
}

// JWKS returns the public keys.
func (m *Manager) JWKS() client.JWKSDocument {
	m.mu.RLock()
	defer m.mu.RUnlock()

	doc := client.JWKSDocument{Keys: []client.JWK{}}
	for _, k := range m.published {
		doc.Keys = append(doc.Keys, client.PublicJWK(k.kid, k.pub))
	}

	return doc
}

// Key implements client.KeySource, so the login service checks its own
// tokens without a fetch.
func (m *Manager) Key(_ context.Context, kid string) (ed25519.PublicKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, k := range m.published {
		if k.kid == kid {
			return k.pub, nil
		}
	}

	return nil, fmt.Errorf("key ID %q", kid)
}

// ActiveKID returns the key ID that signs now.
func (m *Manager) ActiveKID() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.active == nil {
		return ""
	}

	return m.active.kid
}
