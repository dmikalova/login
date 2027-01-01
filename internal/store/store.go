// Package store keeps the accounts, the sessions and the tokens of the login
// service. Postgres is the production store. Memory is a store with the same
// rules, for tests.
//
// The store never keeps a raw token: the refresh tokens, the personal tokens,
// the email tokens and the proof-of-work challenges are kept as SHA-256
// hashes.
package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The errors of the store.
var (
	// ErrNotFound: no row, or a token that is used, expired or revoked.
	ErrNotFound = errors.New("not found")
	// ErrConflict: the identity belongs to a user already.
	ErrConflict = errors.New("conflict")
	// ErrLastIdentity: the identity is the last one of its user.
	ErrLastIdentity = errors.New("the last identity of a user")
	// ErrReused: a refresh token was used a second time after the grace
	// time. The store revoked the session.
	ErrReused = errors.New("refresh token reused")
	// ErrUsernameTaken: another user has the user name, in any case.
	ErrUsernameTaken = errors.New("user name taken")
)

// User is one account.
type User struct {
	ID   string
	Name string
	// Username is the unique user name, or "" for none. Two user names that
	// differ only in case are the same name.
	Username string
	// AvatarCard is the card ID of the avatar. AvatarCrop is the version of
	// the crop rule. The crop box is computed, not stored.
	AvatarCard string
	AvatarCrop int
	// Roles are the site roles of the user, sorted. Only SetRoles changes
	// them: UpdateUser keeps them.
	Roles []string
	// Settings are the settings of the person on every site, by key. Only
	// SetSetting changes them: UpdateUser keeps them.
	Settings  map[string]string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// The identity providers.
const (
	ProviderGoogle  = "google"
	ProviderDiscord = "discord"
	ProviderEmail   = "email"
)

// Identity is one way to sign in to a user: a provider account or an email
// address.
type Identity struct {
	ID       string
	UserID   string
	Provider string
	// Subject is the provider's user ID. For the email provider it is the
	// normalized email address.
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	CreatedAt     time.Time
	LastUsedAt    time.Time
}

// Session is one signed-in browser.
type Session struct {
	ID       string
	UserID   string
	Provider string
	// AuthTime is the time of the last interactive sign-in.
	AuthTime   time.Time
	CreatedAt  time.Time
	LastUsedAt time.Time
	// ExpiresAt moves forward on each refresh: the rolling lifetime.
	ExpiresAt time.Time
	RevokedAt time.Time
}

// Active reports whether the session is usable at now.
func (s Session) Active(now time.Time) bool {
	return s.RevokedAt.IsZero() && now.Before(s.ExpiresAt)
}

// Rotation is the result of RotateRefresh.
type Rotation int

// The results of RotateRefresh.
const (
	// Rotated: the token was good, and the new token replaces it.
	Rotated Rotation = iota + 1
	// Raced: the token was used a moment ago, inside the grace time, for
	// example by two tabs at once. newHash is a second successor of the
	// token, because the browser can have lost the answer of the first use.
	Raced
)

// The email token intents.
const (
	IntentLogin = "login"
	IntentLink  = "link"
)

// EmailToken is a sign-in link that an email carries.
type EmailToken struct {
	Hash       []byte
	Email      string
	Intent     string
	LinkUserID string
	// BindHash is the hash of the browser binding cookie of the request.
	BindHash  []byte
	ReturnURL string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// SigningKey is one access token signing key. The private key is sealed
// with the key encryption key of the config.
type SigningKey struct {
	Kid        string
	Public     []byte
	PrivateEnc []byte
	CreatedAt  time.Time
}

// AuditDomain is the Detail key with the domain of an entry. An entry of
// keyforge.cards does not have it.
const AuditDomain = "domain"

// AuditEntry is one row of the audit log: an admin action or a security
// event.
type AuditEntry struct {
	ID       int64
	At       time.Time
	ActorID  string
	Action   string
	TargetID string
	Detail   map[string]string
}

// DailyCount is the number of sign-ins or sign-ups of one provider on one
// day.
type DailyCount struct {
	Day      time.Time
	Provider string
	Kind     string
	Count    int
}

// The kinds of DailyCount.
const (
	KindSignIn = "sign_in"
	KindSignUp = "sign_up"
)

// Store is the storage of the login service.
type Store interface {
	IdentityBySubject(ctx context.Context, provider, subject string) (Identity, error)
	// UsersWithVerifiedEmail returns the IDs of the users that have an
	// identity with this verified email.
	UsersWithVerifiedEmail(ctx context.Context, email string) ([]string, error)
	CreateUser(ctx context.Context, u User, first Identity) (User, Identity, error)
	// AddIdentity adds an identity to a user. It fails with ErrConflict if
	// the provider and subject belong to a user already.
	AddIdentity(ctx context.Context, id Identity) (Identity, error)
	// TouchIdentity updates the email, the name and the last use.
	TouchIdentity(ctx context.Context, id Identity) error
	User(ctx context.Context, id string) (User, error)
	UpdateUser(ctx context.Context, u User) error
	// SetRoles replaces the site roles of a user. It fails with ErrNotFound
	// for an unknown user.
	SetRoles(ctx context.Context, userID string, roles []string) error
	// SetSetting sets one setting of a user. An empty value removes the
	// setting. It fails with ErrNotFound for an unknown user.
	SetSetting(ctx context.Context, userID, key, value string) error
	Identities(ctx context.Context, userID string) ([]Identity, error)
	// DeleteIdentity removes an identity of a user. It fails with
	// ErrLastIdentity for the last one.
	DeleteIdentity(ctx context.Context, userID, identityID string) error
	// DeleteUser removes the user and every row that belongs to the user.
	DeleteUser(ctx context.Context, id string) error
	// FindUsers finds users by user ID, by email or by user name.
	FindUsers(ctx context.Context, query string) ([]User, error)
	// UsersWithRole returns the users with a site role, by name.
	UsersWithRole(ctx context.Context, role string) ([]User, error)
	// UsersToRename returns the users without a user name, or with a name
	// that is not their user name.
	UsersToRename(ctx context.Context) ([]User, error)
	UserCount(ctx context.Context) (int, error)

	CreateSession(ctx context.Context, s Session, refreshHash []byte) error
	Session(ctx context.Context, id string) (Session, error)
	Sessions(ctx context.Context, userID string) ([]Session, error)
	// RotateRefresh uses a refresh token once. A good token is replaced
	// by newHash and moves the session expiry to now+lifetime. A used
	// token inside grace also adds newHash and gives Raced. A used token
	// after grace revokes the
	// session and gives ErrReused. An unknown, expired or revoked token
	// gives ErrNotFound.
	RotateRefresh(
		ctx context.Context,
		oldHash, newHash []byte,
		now time.Time,
		grace, lifetime time.Duration,
	) (Session, Rotation, error)
	// UseLongToken uses the refresh token of a session of the given
	// provider without a rotation, and moves the session expiry to
	// now+lifetime. An unknown, used, expired or revoked token, or a
	// session of another provider, gives ErrNotFound.
	UseLongToken(
		ctx context.Context,
		hash []byte,
		provider string,
		now time.Time,
		lifetime time.Duration,
	) (Session, error)
	RevokeSession(ctx context.Context, id string, now time.Time) error
	RevokeUserSessions(ctx context.Context, userID string, now time.Time) error

	// CreatePersonalToken stores a personal token with the hash of its text.
	// An unknown user gives ErrNotFound, and a known ID gives ErrConflict.
	CreatePersonalToken(ctx context.Context, t PersonalToken, hash []byte) error
	// PersonalTokens returns the personal tokens of a user, also the expired
	// ones, the newest first.
	PersonalTokens(ctx context.Context, userID string) ([]PersonalToken, error)
	// UsePersonalToken returns the token with the hash and sets its last use.
	// An unknown, revoked or expired token gives ErrNotFound.
	UsePersonalToken(ctx context.Context, hash []byte, now time.Time) (PersonalToken, error)
	// DeletePersonalToken revokes a token of a user and returns it. An unknown
	// token, or a token of another user, gives ErrNotFound.
	DeletePersonalToken(ctx context.Context, userID, id string) (PersonalToken, error)
	// DeletePersonalTokens revokes every token of a user.
	DeletePersonalTokens(ctx context.Context, userID string) error

	CreateEmailToken(ctx context.Context, t EmailToken) error
	CountEmailTokens(ctx context.Context, email string, since time.Time) (int, error)
	// ConsumeEmailToken uses an email token once. A used, expired or
	// unknown token gives ErrNotFound.
	ConsumeEmailToken(ctx context.Context, hash []byte, now time.Time) (EmailToken, error)

	// SpendChallenge records a proof-of-work challenge as used. It returns
	// false if it was used before.
	SpendChallenge(ctx context.Context, hash []byte, expires time.Time) (bool, error)

	SigningKeys(ctx context.Context) ([]SigningKey, error)
	AddSigningKey(ctx context.Context, k SigningKey) error
	DeleteSigningKeysBefore(ctx context.Context, t time.Time) error

	Audit(ctx context.Context, e AuditEntry) error
	AuditFor(ctx context.Context, userID string) ([]AuditEntry, error)
	// RecentAudit returns the newest entries of every domain.
	RecentAudit(ctx context.Context, limit int) ([]AuditEntry, error)
	// DomainAudit returns the newest entries with the AuditDomain value. An
	// empty domain gives the entries without one: those of keyforge.cards.
	DomainAudit(ctx context.Context, domain string, limit int) ([]AuditEntry, error)
	CountEvent(ctx context.Context, day time.Time, provider, kind string) error
	DailyCounts(ctx context.Context, since time.Time) ([]DailyCount, error)

	// VisitSalt returns the salt of the page view counter for the day. If
	// the day has no salt yet, it stores fresh and returns it. So two
	// instances get the same salt.
	VisitSalt(ctx context.Context, day time.Time, fresh []byte) ([]byte, error)
	// RecordView counts one page view of v. If fold is not nil, it first
	// moves the rows of visitor fold on the same day to v.Visitor. So the
	// views before a sign-in join the views after it.
	RecordView(ctx context.Context, v PageView, fold []byte) error
	// PageViews returns the rows from the day of since on.
	PageViews(ctx context.Context, since time.Time) ([]PageView, error)

	// AddQueryErrors adds the counts of the search errors to their rows.
	AddQueryErrors(ctx context.Context, errs []QueryError) error
	// QueryErrors returns the rows from the day of since on.
	QueryErrors(ctx context.Context, since time.Time) ([]QueryError, error)

	// AddInboxItem stores an item and returns its ID. An AccountID that
	// names no user is not stored.
	AddInboxItem(ctx context.Context, it InboxItem) (int64, error)
	// InboxItem returns one item, or ErrNotFound.
	InboxItem(ctx context.Context, id int64) (InboxItem, error)
	// InboxItems returns at most limit items of the filter: the open items
	// first, then the newest first.
	InboxItems(ctx context.Context, f InboxFilter, limit int) ([]InboxItem, error)
	// InboxItemsFor returns the items that name the account.
	InboxItemsFor(ctx context.Context, accountID string) ([]InboxItem, error)
	// OpenInboxCount returns the number of open items.
	OpenInboxCount(ctx context.Context) (int, error)
	// ResolveInboxItem marks an item resolved by the admin at the time. A
	// zero time opens the item again. An unknown item gives ErrNotFound.
	ResolveInboxItem(ctx context.Context, id int64, by string, at time.Time) error
	// SnoozeInboxItem hides an open item until the time. The zero time
	// ends the snooze.
	SnoozeInboxItem(ctx context.Context, id int64, until time.Time) error

	// AddSiteDeletes stores a pending delete of the data of a user on each
	// site. A pending delete that exists stays as it is.
	AddSiteDeletes(ctx context.Context, userID string, sites []string, now time.Time) error
	// SiteDeletes returns at most limit pending deletes with a next try at
	// or before due, the oldest next try first.
	SiteDeletes(ctx context.Context, due time.Time, limit int) ([]SiteDelete, error)
	// FinishSiteDelete removes a pending delete after the site confirms it.
	FinishSiteDelete(ctx context.Context, userID, site string) error
	// FailSiteDelete stores the attempts, the next try and the last error
	// of a pending delete. An unknown one gives ErrNotFound.
	FailSiteDelete(ctx context.Context, d SiteDelete) error

	// DiscordGuilds returns the Discord servers whose roles give site
	// roles, by name.
	DiscordGuilds(ctx context.Context) ([]DiscordGuild, error)
	// SaveDiscordGuild adds a server, or sets the name and the switch of
	// a server.
	SaveDiscordGuild(ctx context.Context, g DiscordGuild) error
	// DeleteDiscordGuild removes a server and its links.
	DeleteDiscordGuild(ctx context.Context, id string) error
	// DiscordRoleLinks returns every link of every server.
	DiscordRoleLinks(ctx context.Context) ([]DiscordRoleLink, error)
	// AddDiscordRoleLink adds a link. A link that exists stays. A server
	// that is not stored gives ErrNotFound.
	AddDiscordRoleLink(ctx context.Context, l DiscordRoleLink) error
	// DeleteDiscordRoleLink removes a link.
	DeleteDiscordRoleLink(ctx context.Context, l DiscordRoleLink) error

	// Cleanup deletes the expired tokens, challenges and sessions, the
	// personal tokens PersonalTokenRetention after their end, the salts of
	// the past days, the page views after PageViewRetention, the query errors
	// after QueryErrorRetention, and the inbox items resolved before
	// InboxRetention.
	Cleanup(ctx context.Context, now time.Time) error
}

// NewID returns a random UUID (version 4).
func NewID() string {
	var b [16]byte

	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80

	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Day returns the UTC date of t.
func Day(t time.Time) time.Time {
	y, m, d := t.UTC().Date()

	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// Retention of the rows that Cleanup deletes.
const (
	// EmailTokenRetention keeps the email tokens for the per-email rate
	// limit after they expire.
	EmailTokenRetention = 24 * time.Hour
	// SessionRetention keeps an ended session for reuse detection.
	SessionRetention = 30 * 24 * time.Hour
	// PageViewRetention keeps the page views for a comparison with the
	// same month of the year before.
	PageViewRetention = 400 * 24 * time.Hour
	// QueryErrorRetention keeps the search errors of the sites for a view
	// of the last months.
	QueryErrorRetention = 90 * 24 * time.Hour
)

// PageView is the views of one visitor on one page of one site on one day.
type PageView struct {
	Day time.Time
	// Visitor is the keyed hash of the visitor (package visits).
	Visitor []byte
	// Site is the host of the site, such as gallery.keyforge.cards.
	Site string
	// Path is the path of the page, without the query.
	Path  string
	Views int
	// SignedIn is true when a view of the row came with a sign-in.
	SignedIn bool
	// NotFound is true when the last view of the row was a 404: the site
	// showed its main view at a path that is not a page.
	NotFound bool
}

// sortedRoles returns the roles sorted and without repeats. It never returns
// nil, so the Postgres column gets an empty array.
func sortedRoles(roles []string) []string {
	out := slices.Clone(roles)
	slices.Sort(out)

	return append([]string{}, slices.Compact(out)...)
}
