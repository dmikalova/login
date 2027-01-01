package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/store"
)

// The limits of the personal tokens (ADR 0009).
const (
	// MaxTokenName is the longest name of a token, in runes.
	MaxTokenName = 60
	// MaxTokens bounds the working tokens of a user.
	MaxTokens = 50
	// maxTokenYear is the last year that JSON can write, for the export.
	maxTokenYear = 9999
)

// The errors of the personal tokens.
var (
	// ErrTokenName: the name is empty or too long.
	ErrTokenName = errors.New("not a name for a token")
	// ErrTokenExpiry: the end is missing, in the past or not a real date.
	ErrTokenExpiry = errors.New("not an end date for a token")
	// ErrTokenScope: the domain has no such scope, or the user does not have
	// its role.
	ErrTokenScope = errors.New("the user cannot give this scope")
	// ErrTooManyTokens: the user has MaxTokens tokens.
	ErrTooManyTokens = errors.New("too many tokens")
	// ErrTokenMade: the request made a token before.
	ErrTokenMade = errors.New("the request made a token before")
	// ErrNoToken: the personal token is unknown, revoked or expired.
	ErrNoToken = errors.New("no valid personal token")
)

// TokenRequest asks for a personal token.
type TokenRequest struct {
	// ID is the ID of the new token. The second request with one ID fails, so
	// a repeated form makes no second token. Another text gives a new ID.
	ID    string
	Name  string
	Scope string
	// Expires is the end. A token without an end needs NeverExpires, so a
	// missing date cannot make one.
	Expires      time.Time
	NeverExpires bool
}

// end returns the end of the token, or zero for a token that never ends.
func (r TokenRequest) end(now time.Time) (time.Time, error) {
	if r.NeverExpires {
		return time.Time{}, nil
	}

	if !r.Expires.After(now) || r.Expires.Year() > maxTokenYear {
		return time.Time{}, ErrTokenExpiry
	}

	return r.Expires, nil
}

// TokensOn reports whether the domain has personal tokens.
func (s *Service) TokensOn() bool { return len(s.Config.Scopes) > 0 }

// ScopesFor returns the scopes of the domain whose role the user has.
func (s *Service) ScopesFor(ctx context.Context, u store.User) []client.Scope {
	if !s.TokensOn() {
		return nil
	}

	roles := s.Roles(ctx, u)

	return slices.DeleteFunc(slices.Clone(s.Config.Scopes), func(c client.Scope) bool {
		return !slices.Contains(roles, c.Role)
	})
}

// allowed returns a scope of the domain if the user has its role now.
func (s *Service) allowed(ctx context.Context, u store.User, scope string) bool {
	return slices.ContainsFunc(s.ScopesFor(ctx, u), func(c client.Scope) bool {
		return c.Name == scope
	})
}

// NewPersonalToken makes a personal token and returns its text, which the
// service cannot give again. The caller checks that the sign-in is recent.
func (s *Service) NewPersonalToken(
	ctx context.Context,
	userID string,
	req TokenRequest,
) (string, store.PersonalToken, error) {
	now := s.now()

	name := cleanText(req.Name)
	if name == "" || utf8.RuneCountInString(name) > MaxTokenName {
		return "", store.PersonalToken{}, ErrTokenName
	}

	end, err := req.end(now)
	if err != nil {
		return "", store.PersonalToken{}, err
	}

	u, err := s.Store.User(ctx, userID)
	if err != nil {
		return "", store.PersonalToken{}, err
	}

	if !s.allowed(ctx, u, req.Scope) {
		return "", store.PersonalToken{}, ErrTokenScope
	}

	id, err := s.newTokenID(ctx, userID, req.ID)
	if err != nil {
		return "", store.PersonalToken{}, err
	}

	t := store.PersonalToken{
		ID:        id,
		UserID:    userID,
		Name:      name,
		Scope:     req.Scope,
		CreatedAt: now,
		ExpiresAt: end,
	}
	token := client.PersonalTokenPrefix + seal.Token()

	err = s.Store.CreatePersonalToken(ctx, t, s.hash(token))
	if errors.Is(err, store.ErrConflict) {
		return "", store.PersonalToken{}, ErrTokenMade
	}

	if err != nil {
		return "", store.PersonalToken{}, fmt.Errorf("create a personal token: %w", err)
	}

	s.auditToken(ctx, "token.create", t)

	return token, t, nil
}

// newTokenID returns the ID of a new token if the user can have one more.
func (s *Service) newTokenID(ctx context.Context, userID, want string) (string, error) {
	have, err := s.Store.PersonalTokens(ctx, userID)
	if err != nil {
		return "", err
	}

	working := 0

	for _, t := range have {
		if t.ID == want {
			return "", ErrTokenMade
		}

		if !t.Ended(s.now()) {
			working++
		}
	}

	if working >= MaxTokens {
		return "", ErrTooManyTokens
	}

	if !store.ValidID(want) {
		return store.NewID(), nil
	}

	return want, nil
}

// PersonalTokens returns the personal tokens of a user on every domain.
func (s *Service) PersonalTokens(
	ctx context.Context,
	userID string,
) ([]store.PersonalToken, error) {
	return s.Store.PersonalTokens(ctx, userID)
}

// RevokePersonalToken revokes a token of a user. An access token that it gave
// works until its end, AccessTTL at most.
func (s *Service) RevokePersonalToken(ctx context.Context, userID, id string) error {
	t, err := s.Store.DeletePersonalToken(ctx, userID, id)
	if err != nil {
		return err
	}

	s.auditToken(ctx, "token.revoke", t)

	return nil
}

// auditToken writes an audit entry. The entry stays after an account delete,
// so it does not hold the name of the token.
func (s *Service) auditToken(ctx context.Context, action string, t store.PersonalToken) {
	s.audit(ctx, store.AuditEntry{
		Action:   action,
		TargetID: t.UserID,
		Detail:   map[string]string{"token": t.ID, "scope": t.Scope},
	})
}

// ScopedAccess is an access token with a scope.
type ScopedAccess struct {
	Token     string
	Scope     string
	ExpiresIn time.Duration
}

// TradePersonalToken trades a personal token for an access token with its
// scope. The access token never lives past the end of the personal token. A
// token that is unknown, revoked or expired, or that belongs to another
// domain, gives ErrNoToken. A user who lost the role of the scope gives
// ErrTokenScope.
func (s *Service) TradePersonalToken(ctx context.Context, token string) (ScopedAccess, error) {
	if !s.TokensOn() || len(token) > 128 || !strings.HasPrefix(token, client.PersonalTokenPrefix) {
		return ScopedAccess{}, ErrNoToken
	}

	now := s.now()

	t, err := s.Store.UsePersonalToken(ctx, s.hash(token), now)
	if errors.Is(err, store.ErrNotFound) {
		return ScopedAccess{}, ErrNoToken
	}

	if err != nil {
		return ScopedAccess{}, err
	}

	u, err := s.Store.User(ctx, t.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return ScopedAccess{}, ErrNoToken
	}

	if err != nil {
		return ScopedAccess{}, err
	}

	if !s.allowed(ctx, u, t.Scope) {
		return ScopedAccess{}, ErrTokenScope
	}

	ttl := AccessTTL
	if !t.ExpiresAt.IsZero() {
		ttl = min(ttl, t.ExpiresAt.Sub(now))
	}

	access, err := s.Signer.SignScoped(&client.ScopedClaims{
		Issuer:   s.Config.Issuer,
		Audience: client.Domain(s.Config.Audience).ScopedAudience(),
		Subject:  u.ID,
		IssuedAt: now.Unix(),
		Expires:  now.Add(ttl).Unix(),
		Scope:    t.Scope,
		Name:     u.Name,
		Username: u.Username,
	})

	return ScopedAccess{Token: access, Scope: t.Scope, ExpiresIn: ttl}, err
}
