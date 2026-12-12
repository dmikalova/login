package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/store"
)

// ExtensionProvider is the provider of the sessions of the Amasser browser
// extension. The session list of the account page shows them, and a
// revoke of the session disconnects the extension.
const ExtensionProvider = "extension"

// NewExtensionToken makes a session for the Amasser extension of a signed-in
// user and returns its token. The extension keeps the token and trades it
// for access tokens with ExtensionAccess. The token does not rotate: a
// service worker can stop between a rotation and the save of the new token.
func (s *Service) NewExtensionToken(ctx context.Context, from store.Session) (string, error) {
	now := s.now()
	sess := store.Session{
		ID:         store.NewID(),
		UserID:     from.UserID,
		Provider:   ExtensionProvider,
		AuthTime:   from.AuthTime,
		CreatedAt:  now,
		LastUsedAt: now,
		ExpiresAt:  now.Add(SessionLifetime),
	}
	token := seal.Token()

	if err := s.Store.CreateSession(ctx, sess, seal.Hash(token)); err != nil {
		return "", fmt.Errorf("create an extension session: %w", err)
	}

	return token, nil
}

// RevokeExtensionToken ends the session of an extension token.
func (s *Service) RevokeExtensionToken(ctx context.Context, token string) error {
	if token == "" || len(token) > 128 {
		return ErrNoSession
	}

	sess, err := s.Store.UseLongToken(ctx, seal.Hash(token), ExtensionProvider, s.now(), 0)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNoSession
	}

	if err != nil {
		return err
	}

	return s.Store.RevokeSession(ctx, sess.ID, s.now())
}

// ExtensionAccess trades an extension token for an access token. Each use
// moves the session expiry forward, so a used extension stays connected.
func (s *Service) ExtensionAccess(ctx context.Context, token string) (string, store.User, error) {
	if token == "" || len(token) > 128 {
		return "", store.User{}, ErrNoSession
	}

	sess, err := s.Store.UseLongToken(
		ctx,
		seal.Hash(token),
		ExtensionProvider,
		s.now(),
		SessionLifetime,
	)
	if errors.Is(err, store.ErrNotFound) {
		return "", store.User{}, ErrNoSession
	}

	if err != nil {
		return "", store.User{}, err
	}

	u, err := s.Store.User(ctx, sess.UserID)
	if err != nil {
		return "", store.User{}, err
	}

	access, err := s.Access(ctx, sess)

	return access, u, err
}
