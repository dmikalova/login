// Package auth holds the account rules of the login service: sign-in and
// account linking, sessions and refresh, email links, profile, export and
// deletion. The HTTP layer is in package server.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/avatar"
	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/store"
)

// The times of the sessions and the tokens.
const (
	AccessTTL       = 15 * time.Minute
	SessionLifetime = 365 * 24 * time.Hour
	// RefreshGrace is how long a used refresh token still gives new tokens
	// instead of a reuse alarm, for two tabs that refresh at once or a
	// browser that lost the answer of the first refresh.
	RefreshGrace = 20 * time.Second
	EmailTTL     = 15 * time.Minute
	// The per-email limits of the email links.
	EmailWindow       = 15 * time.Minute
	EmailPerWindow    = 3
	EmailPerDay       = 10
	DefaultName       = "Player"
	MaxNameRunes      = 40
	maxEmailLength    = 254
	auditRefreshReuse = "session.refresh_reuse"
)

// The errors of the service.
var (
	// ErrIdentityTaken: the identity belongs to another user.
	ErrIdentityTaken = errors.New("this sign-in method belongs to another account")
	// ErrEmailTaken: the verified email belongs to another user.
	ErrEmailTaken = errors.New("this email belongs to another account")
	// ErrBadEmail: the text is not an email address.
	ErrBadEmail = errors.New("not an email address")
	// ErrNoSession: the refresh token or the session is not valid.
	ErrNoSession = errors.New("no valid session")
	// ErrUnknownCard: the card cannot be an avatar.
	ErrUnknownCard = errors.New("this card cannot be an avatar")
)

// Signer signs access tokens.
type Signer interface {
	Sign(c *client.Claims) (string, error)
	SignScoped(c *client.ScopedClaims) (string, error)
}

// Message is one email.
type Message struct {
	To, Subject, Text, HTML string
}

// Mailer sends email.
type Mailer interface {
	Send(ctx context.Context, m Message) error
}

// Config holds the settings of the service.
type Config struct {
	// Issuer is the origin of the login service, for example
	// https://login.keyforge.cards.
	Issuer   string
	Audience string
	// Product is the name of the sites in the sign-in email. Default:
	// "KF Cards (keyforge.cards)".
	Product Product
	// HashTag goes after the hash of each refresh, personal and email token
	// in the store. A token of one domain is then unknown on another domain. The
	// first domain has no tag, so its stored hashes stay valid. The tag also
	// marks the audit entries of the domain.
	HashTag string
	// Scopes are the scopes of the personal tokens of the domain. None turns
	// the personal tokens off (ADR 0009).
	Scopes []client.Scope
	// Admins are the user IDs of the admins.
	Admins []string
	// AdminRoles are the site roles that each admin has on the domain. The
	// store does not hold them, so they end with the admin right.
	AdminRoles []string
}

// Product names the sites of a domain in the sign-in email.
type Product struct {
	// Name is the name in a sentence, such as "KF Cards".
	Name string
	// Signature is the last line of the email.
	Signature string
}

// Service is the account logic of one domain. See ForDomain.
type Service struct {
	Store   store.Store
	Signer  Signer
	Avatars avatar.Source
	Mailer  Mailer
	// Discord gives the roles of the Discord roles of a user (ADR 0007).
	// Nil gives none.
	Discord RoleSource
	Config  Config
	Log     *slog.Logger
	Now     func() time.Time
}

// ForDomain returns a service with the same accounts for another domain. It
// signs tokens for the issuer and the audience of cfg, and it knows only the
// refresh and email tokens with the tag of cfg.
func (s *Service) ForDomain(cfg Config, m Mailer) *Service {
	d := *s
	d.Config, d.Mailer = cfg, m

	return &d
}

// hash returns the store key of a token. A plain hash has 32 bytes and a
// tagged hash is longer, so no token can have the key of another domain.
func (s *Service) hash(token string) []byte {
	return append(seal.Hash(token), s.Config.HashTag...)
}

// RoleSource gives site roles from outside the store.
type RoleSource interface {
	Roles(ctx context.Context, userID string) ([]string, error)
}

// Roles returns the roles of a user: the roles that an admin gave, the
// roles of the Discord roles of the user, and AdminRoles for an admin. A
// failed Discord lookup gives fewer roles, never more.
func (s *Service) Roles(ctx context.Context, u store.User) []string {
	out := slices.Clone(u.Roles)

	if s.IsAdmin(u.ID) {
		out = append(out, s.Config.AdminRoles...)
	}

	if s.Discord != nil {
		extra, err := s.Discord.Roles(ctx, u.ID)
		if err != nil {
			s.log().Warn("read the Discord roles", "user", u.ID, "error", err)
		}

		out = append(out, extra...)
	}

	slices.Sort(out)

	return append([]string{}, slices.Compact(out)...)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}

	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}

	return slog.Default()
}

// External is an identity that a provider vouches for.
type External struct {
	Provider      string
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
}

// IsAdmin reports whether a user is in the admin allowlist.
func (s *Service) IsAdmin(userID string) bool {
	return userID != "" && slices.Contains(s.Config.Admins, userID)
}

// SignIn finds or makes the user of an external identity:
//
//  1. The identity is known: its user.
//  2. The provider says the email is verified, and exactly one user has
//     that verified email: the identity joins that user.
//  3. Otherwise: a new user with this identity. An unverified email never
//     joins an account; the user can link it later while signed in.
func (s *Service) SignIn(ctx context.Context, ext External) (store.User, error) {
	now := s.now()
	ext.Email = normalizeEmail(ext.Email)

	id, err := s.Store.IdentityBySubject(ctx, ext.Provider, ext.Subject)
	if err == nil {
		s.touch(ctx, id, ext, now)
		s.count(ctx, ext.Provider, store.KindSignIn)

		return s.Store.User(ctx, id.UserID)
	}

	if !errors.Is(err, store.ErrNotFound) {
		return store.User{}, err
	}

	if ext.EmailVerified && ext.Email != "" {
		owners, err := s.Store.UsersWithVerifiedEmail(ctx, ext.Email)
		if err != nil {
			return store.User{}, err
		}

		if len(owners) == 1 {
			if _, err := s.Store.AddIdentity(ctx, identityOf(owners[0], ext, now)); err != nil {
				return store.User{}, err
			}

			s.count(ctx, ext.Provider, store.KindSignIn)

			return s.Store.User(ctx, owners[0])
		}
	}

	u := store.User{
		Name:       CleanName(ext.Name),
		AvatarCrop: avatar.CropVersion,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if ix := s.index(); ix != nil {
		if e, ok := ix.Random(); ok {
			u.AvatarCard = e.CardID
		}
	}

	u, _, err = s.Store.CreateUser(ctx, u, identityOf("", ext, now))
	if errors.Is(err, store.ErrConflict) {
		// Another request made the identity at the same moment.
		return s.SignIn(ctx, ext)
	}

	if err != nil {
		return store.User{}, err
	}

	s.count(ctx, ext.Provider, store.KindSignUp)

	return s.AssignUsername(ctx, u, ext.Name)
}

func identityOf(userID string, ext External, now time.Time) store.Identity {
	return store.Identity{
		UserID:        userID,
		Provider:      ext.Provider,
		Subject:       ext.Subject,
		Email:         ext.Email,
		EmailVerified: ext.EmailVerified,
		Name:          strings.TrimSpace(ext.Name),
		CreatedAt:     now,
		LastUsedAt:    now,
	}
}

func (s *Service) touch(ctx context.Context, id store.Identity, ext External, now time.Time) {
	id.Email, id.EmailVerified, id.Name, id.LastUsedAt = ext.Email, ext.EmailVerified, strings.TrimSpace(
		ext.Name,
	), now
	if err := s.Store.TouchIdentity(ctx, id); err != nil {
		s.log().Warn("update an identity", "error", err)
	}
}

func (s *Service) count(ctx context.Context, provider, kind string) {
	if err := s.Store.CountEvent(ctx, s.now(), provider, kind); err != nil {
		s.log().Warn("count a sign-in", "error", err)
	}
}

func (s *Service) index() *avatar.Index {
	if s.Avatars == nil {
		return nil
	}

	return s.Avatars.Current()
}

// Link adds an external identity to a signed-in user. It refuses an
// identity of another user, and a verified email of another user.
func (s *Service) Link(ctx context.Context, userID string, ext External) error {
	now := s.now()
	ext.Email = normalizeEmail(ext.Email)

	id, err := s.Store.IdentityBySubject(ctx, ext.Provider, ext.Subject)
	if err == nil {
		if id.UserID != userID {
			return ErrIdentityTaken
		}

		s.touch(ctx, id, ext, now)

		return nil
	}

	if !errors.Is(err, store.ErrNotFound) {
		return err
	}

	if ext.EmailVerified && ext.Email != "" {
		owners, err := s.Store.UsersWithVerifiedEmail(ctx, ext.Email)
		if err != nil {
			return err
		}

		for _, o := range owners {
			if o != userID {
				return ErrEmailTaken
			}
		}
	}

	_, err = s.Store.AddIdentity(ctx, identityOf(userID, ext, now))
	if errors.Is(err, store.ErrConflict) {
		return ErrIdentityTaken
	}

	return err
}

// Unlink removes an identity of a user. The last identity stays.
func (s *Service) Unlink(ctx context.Context, userID, identityID string) error {
	return s.Store.DeleteIdentity(ctx, userID, identityID)
}

// Tokens are the credentials of a session.
type Tokens struct {
	Session store.Session
	Access  string
	Refresh string
}

// NewSession signs a user in: a new session with a refresh token and an
// access token.
func (s *Service) NewSession(ctx context.Context, userID, provider string) (Tokens, error) {
	now := s.now()
	sess := store.Session{
		ID:         store.NewID(),
		UserID:     userID,
		Provider:   provider,
		AuthTime:   now,
		CreatedAt:  now,
		LastUsedAt: now,
		ExpiresAt:  now.Add(SessionLifetime),
	}
	refresh := seal.Token()

	if err := s.Store.CreateSession(ctx, sess, s.hash(refresh)); err != nil {
		return Tokens{}, fmt.Errorf("create a session: %w", err)
	}

	access, err := s.Access(ctx, sess)
	if err != nil {
		return Tokens{}, err
	}

	return Tokens{Session: sess, Access: access, Refresh: refresh}, nil
}

// Refresh uses a refresh token once and returns new tokens. It rolls the
// session lifetime forward. A reused token revokes the session and writes
// an audit entry.
func (s *Service) Refresh(ctx context.Context, refresh string) (Tokens, error) {
	if refresh == "" || len(refresh) > 128 {
		return Tokens{}, ErrNoSession
	}

	next := seal.Token()

	sess, rot, err := s.Store.RotateRefresh(
		ctx,
		s.hash(refresh),
		s.hash(next),
		s.now(),
		RefreshGrace,
		SessionLifetime,
	)

	switch {
	case errors.Is(err, store.ErrReused):
		s.audit(ctx, store.AuditEntry{Action: auditRefreshReuse})
		s.log().Warn("a refresh token was reused: the session is revoked")

		return Tokens{}, ErrNoSession
	case errors.Is(err, store.ErrNotFound):
		return Tokens{}, ErrNoSession
	case err != nil:
		return Tokens{}, err
	case rot == store.Raced:
		s.log().Info("a refresh token was used again inside the grace time")
	}

	access, err := s.Access(ctx, sess)
	if err != nil {
		return Tokens{}, err
	}

	return Tokens{Session: sess, Access: access, Refresh: next}, nil
}

// Access signs an access token of a session with the current profile.
func (s *Service) Access(ctx context.Context, sess store.Session) (string, error) {
	u, err := s.Store.User(ctx, sess.UserID)
	if err != nil {
		return "", err
	}

	now := s.now()
	c := &client.Claims{
		Issuer:   s.Config.Issuer,
		Audience: s.Config.Audience,
		Subject:  u.ID,
		Session:  sess.ID,
		IssuedAt: now.Unix(),
		Expires:  now.Add(AccessTTL).Unix(),
		AuthTime: sess.AuthTime.Unix(),
		Name:     u.Name,
		Username: u.Username,
		Avatar:   s.AvatarOf(u),
		Admin:    s.IsAdmin(u.ID),
		Roles:    s.Roles(ctx, u),
	}

	return s.Signer.Sign(c)
}

// AvatarOf returns the avatar of a user, or nil when the card is not in the
// current dataset.
func (s *Service) AvatarOf(u store.User) *client.Avatar {
	ix := s.index()
	if ix == nil || u.AvatarCard == "" {
		return nil
	}

	e, ok := ix.Get(u.AvatarCard)
	if !ok {
		return nil
	}

	return e.Avatar(u.AvatarCrop)
}

// Session returns an active session.
func (s *Service) Session(ctx context.Context, id string) (store.Session, error) {
	sess, err := s.Store.Session(ctx, id)
	if err != nil || !sess.Active(s.now()) {
		return store.Session{}, ErrNoSession
	}

	return sess, nil
}

// Logout revokes one session.
func (s *Service) Logout(ctx context.Context, sessionID string) error {
	return s.Store.RevokeSession(ctx, sessionID, s.now())
}

// LogoutAll revokes every session and every personal token of a user. The
// tokens go first: if a step fails, the user still has the session to try
// again.
func (s *Service) LogoutAll(ctx context.Context, userID string) error {
	if err := s.Store.DeletePersonalTokens(ctx, userID); err != nil {
		return err
	}

	return s.Store.RevokeUserSessions(ctx, userID, s.now())
}

func (s *Service) audit(ctx context.Context, e store.AuditEntry) {
	if err := s.Audit(ctx, e); err != nil {
		s.log().Error("write the audit log", "action", e.Action, "error", err)
	}
}

// Audit writes an audit entry of the domain and returns its error.
func (s *Service) Audit(ctx context.Context, e store.AuditEntry) error {
	e.At = s.now()

	if s.Config.HashTag != "" {
		detail := map[string]string{}
		maps.Copy(detail, e.Detail)
		detail[store.AuditDomain] = s.Config.HashTag
		e.Detail = detail
	}

	return s.Store.Audit(ctx, e)
}

// CleanName makes a display name: no control characters, single spaces,
// at most MaxNameRunes runes, and DefaultName when empty.
func CleanName(name string) string {
	out := cleanText(name)
	if utf8.RuneCountInString(out) > MaxNameRunes {
		out = strings.TrimSpace(string([]rune(out)[:MaxNameRunes]))
	}

	if out == "" {
		return DefaultName
	}

	return out
}

// cleanText removes the control characters and makes single spaces.
func cleanText(text string) string {
	var b strings.Builder

	for _, r := range text {
		switch {
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf):
			continue
		case unicode.IsSpace(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}

	return strings.Join(strings.Fields(b.String()), " ")
}

// NormalizeEmail returns the lowercase address of an email, or ErrBadEmail.
func NormalizeEmail(raw string) (string, error) {
	e := normalizeEmail(raw)
	if e == "" || len(e) > maxEmailLength {
		return "", ErrBadEmail
	}

	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e || a.Name != "" {
		return "", ErrBadEmail
	}

	local, domain, ok := strings.Cut(e, "@")
	if !ok || local == "" || !strings.Contains(domain, ".") ||
		strings.ContainsAny(e, " \t\r\n<>\"") {
		return "", ErrBadEmail
	}

	return e, nil
}

func normalizeEmail(raw string) string { return strings.ToLower(strings.TrimSpace(raw)) }
