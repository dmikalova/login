package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html"
	"time"

	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/store"
)

// EmailRequest asks for a sign-in link.
type EmailRequest struct {
	Email  string
	Intent string
	// LinkUserID is the signed-in user of a link request.
	LinkUserID string
	// Bind is the value of the browser binding cookie.
	Bind string
	// Return is the checked return URL.
	Return string
	// VerifyURL makes the link of a token.
	VerifyURL func(token string) string
}

// RequestEmail sends a sign-in link. Past the per-email limits it sends
// nothing and still returns nil, so the answer never tells whether an
// address has an account or asked before.
func (s *Service) RequestEmail(ctx context.Context, r EmailRequest) error {
	email, err := NormalizeEmail(r.Email)
	if err != nil {
		return err
	}

	if s.Mailer == nil {
		return errors.New("email sign-in is off")
	}

	now := s.now()

	recent, err := s.Store.CountEmailTokens(ctx, email, now.Add(-EmailWindow))
	if err != nil {
		return err
	}

	daily, err := s.Store.CountEmailTokens(ctx, email, now.Add(-24*time.Hour))
	if err != nil {
		return err
	}

	if recent >= EmailPerWindow || daily >= EmailPerDay {
		s.log().Info("email link limit reached")

		return nil
	}

	token := seal.Token()
	t := store.EmailToken{
		Hash:       s.hash(token),
		Email:      email,
		Intent:     r.Intent,
		LinkUserID: r.LinkUserID,
		ReturnURL:  r.Return,
		CreatedAt:  now,
		ExpiresAt:  now.Add(EmailTTL),
	}

	if r.Bind != "" {
		t.BindHash = seal.Hash(r.Bind)
	}

	if err := s.Store.CreateEmailToken(ctx, t); err != nil {
		return err
	}

	return s.Mailer.Send(ctx, s.signInMessage(email, r.VerifyURL(token), r.Intent))
}

// EmailResult is a used email token.
type EmailResult struct {
	Token store.EmailToken
	// Bound is true when the link opened in the browser that asked for it.
	Bound bool
}

// ConsumeEmail uses an email token once.
func (s *Service) ConsumeEmail(ctx context.Context, token, bind string) (EmailResult, error) {
	if token == "" || len(token) > 128 {
		return EmailResult{}, store.ErrNotFound
	}

	t, err := s.Store.ConsumeEmailToken(ctx, s.hash(token), s.now())
	if err != nil {
		return EmailResult{}, err
	}

	bound := bind != "" && len(t.BindHash) > 0 &&
		subtle.ConstantTimeCompare(t.BindHash, seal.Hash(bind)) == 1

	return EmailResult{Token: t, Bound: bound}, nil
}

// keyforgeCards is the default product.
var keyforgeCards = Product{Name: "KF Cards", Signature: "KF Cards (keyforge.cards)"}

// signInMessage is the email with the sign-in link.
func (s *Service) signInMessage(email, link, intent string) Message {
	p := s.Config.Product
	if p == (Product{}) {
		p = keyforgeCards
	}

	action := "sign in to " + p.Name
	if intent == store.IntentLink {
		action = "add this email to your " + p.Name + " account"
	}

	text := fmt.Sprintf(`Hello,

Use this link to %s:

%s

The link works once, for 15 minutes.

If you did not ask for this email, ignore it. Nobody can sign in without the link.

%s
`, action, link, p.Signature)

	page := fmt.Sprintf(`<!DOCTYPE html><html><body style="font-family:sans-serif;line-height:1.5">
<p>Hello,</p>
<p>Use this link to %s:</p>
<p><a href="%s">%s</a></p>
<p>The link works once, for 15 minutes.</p>
<p>If you did not ask for this email, ignore it. Nobody can sign in without the link.</p>
<p>%s</p>
</body></html>`, html.EscapeString(action), html.EscapeString(link), html.EscapeString(link),
		html.EscapeString(p.Signature))

	return Message{To: email, Subject: "Your " + p.Name + " sign-in link", Text: text, HTML: page}
}

// Profile is the account data that the account page and API show.
type Profile struct {
	User       store.User
	Identities []store.Identity
}

// Profile returns the account of a user.
func (s *Service) Profile(ctx context.Context, userID string) (Profile, error) {
	u, err := s.Store.User(ctx, userID)
	if err != nil {
		return Profile{}, err
	}

	ids, err := s.Store.Identities(ctx, userID)
	if err != nil {
		return Profile{}, err
	}

	return Profile{User: u, Identities: ids}, nil
}

// SetAvatar changes the avatar to a card with art.
func (s *Service) SetAvatar(ctx context.Context, userID, cardID string) (store.User, error) {
	ix := s.index()
	if ix == nil {
		return store.User{}, ErrUnknownCard
	}

	if _, ok := ix.Get(cardID); !ok {
		return store.User{}, ErrUnknownCard
	}

	u, err := s.Store.User(ctx, userID)
	if err != nil {
		return store.User{}, err
	}

	u.AvatarCard, u.AvatarCrop, u.UpdatedAt = cardID, 1, s.now()

	return u, s.Store.UpdateUser(ctx, u)
}

// Export is all the data that the service holds about a user.
type Export struct {
	ExportedAt time.Time        `json:"exported_at"`
	User       ExportUser       `json:"user"`
	Identities []ExportIdentity `json:"identities"`
	Sessions   []ExportSession  `json:"sessions"`
	Tokens     []ExportToken    `json:"personal_tokens"`
	Audit      []ExportAudit    `json:"audit_log"`
	Feedback   []ExportFeedback `json:"feedback"`
	Notes      []string         `json:"notes"`
}

// ExportUser is the user row.
type ExportUser struct {
	ID         string            `json:"id"`
	Username   string            `json:"username,omitempty"`
	AvatarCard string            `json:"avatar_card,omitempty"`
	AvatarCrop int               `json:"avatar_crop_rule"`
	Roles      []string          `json:"roles,omitempty"`
	Settings   map[string]string `json:"settings,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
}

// ExportIdentity is one identity.
type ExportIdentity struct {
	Provider      string    `json:"provider"`
	Subject       string    `json:"provider_user_id"`
	Email         string    `json:"email,omitempty"`
	EmailVerified bool      `json:"email_verified"`
	Name          string    `json:"provider_name,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	LastUsedAt    time.Time `json:"last_used_at"`
}

// ExportSession is one session.
type ExportSession struct {
	Provider   string     `json:"provider"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt time.Time  `json:"last_used_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// ExportToken is one personal token, without its text or its hash.
type ExportToken struct {
	Name       string     `json:"name"`
	Scope      string     `json:"scope"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	// ExpiresAt is null for a token that never ends.
	ExpiresAt *time.Time `json:"expires_at"`
}

// ExportFeedback is one feedback message with a follow-up to the user.
type ExportFeedback struct {
	At       time.Time `json:"at"`
	Site     string    `json:"site"`
	Message  string    `json:"message"`
	FollowUp string    `json:"follow_up"`
}

// ExportAudit is one audit entry about the user.
type ExportAudit struct {
	At     time.Time `json:"at"`
	Action string    `json:"action"`
}

// Export returns everything that the service holds about a user.
func (s *Service) Export(ctx context.Context, userID string) (Export, error) {
	p, err := s.Profile(ctx, userID)
	if err != nil {
		return Export{}, err
	}

	sessions, err := s.Store.Sessions(ctx, userID)
	if err != nil {
		return Export{}, err
	}

	tokens, err := s.Store.PersonalTokens(ctx, userID)
	if err != nil {
		return Export{}, err
	}

	audit, err := s.Store.AuditFor(ctx, userID)
	if err != nil {
		return Export{}, err
	}

	feedback, err := s.Store.InboxItemsFor(ctx, userID)
	if err != nil {
		return Export{}, err
	}

	u := p.User
	out := Export{
		ExportedAt: s.now().UTC(),
		User: ExportUser{
			ID:         u.ID,
			Username:   u.Username,
			AvatarCard: u.AvatarCard,
			AvatarCrop: u.AvatarCrop,
			Roles:      u.Roles,
			Settings:   u.Settings,
			CreatedAt:  u.CreatedAt,
			UpdatedAt:  u.UpdatedAt,
		},
		Identities: []ExportIdentity{},
		Sessions:   []ExportSession{},
		Tokens:     []ExportToken{},
		Audit:      []ExportAudit{},
		Feedback:   []ExportFeedback{},
		Notes: []string{
			"The service keeps refresh tokens, personal tokens and email links only as hashes. They are not in this export.",
			"The minigames keep game progress in the browser (localStorage) of each site, not on the server.",
			"The sites list has the data that a site keeps on its server for the account, such as the deck data of decks.keyforge.cards.",
		},
	}

	for _, id := range p.Identities {
		out.Identities = append(out.Identities, ExportIdentity{
			Provider:      id.Provider,
			Subject:       id.Subject,
			Email:         id.Email,
			EmailVerified: id.EmailVerified,
			Name:          id.Name,
			CreatedAt:     id.CreatedAt,
			LastUsedAt:    id.LastUsedAt,
		})
	}

	for _, ss := range sessions {
		e := ExportSession{
			Provider:   ss.Provider,
			CreatedAt:  ss.CreatedAt,
			LastUsedAt: ss.LastUsedAt,
			ExpiresAt:  ss.ExpiresAt,
		}
		if !ss.RevokedAt.IsZero() {
			r := ss.RevokedAt
			e.RevokedAt = &r
		}

		out.Sessions = append(out.Sessions, e)
	}

	for _, t := range tokens {
		e := ExportToken{
			Name: t.Name, Scope: t.Scope, CreatedAt: t.CreatedAt,
		}
		if !t.LastUsedAt.IsZero() {
			used := t.LastUsedAt
			e.LastUsedAt = &used
		}

		if !t.ExpiresAt.IsZero() {
			end := t.ExpiresAt
			e.ExpiresAt = &end
		}

		out.Tokens = append(out.Tokens, e)
	}

	for _, a := range audit {
		out.Audit = append(out.Audit, ExportAudit{At: a.At, Action: a.Action})
	}

	for _, f := range feedback {
		out.Feedback = append(out.Feedback, ExportFeedback{
			At: f.CreatedAt, Site: f.Site, Message: f.Body, FollowUp: f.FollowUp,
		})
	}

	return out, nil
}

// Delete revokes every session of a user and deletes the user and all
// personal data. actorID is the admin for a data request, or the user. The
// audit entry keeps only the two IDs.
func (s *Service) Delete(ctx context.Context, userID, actorID string) error {
	if err := s.Store.RevokeUserSessions(ctx, userID, s.now()); err != nil {
		return err
	}

	if err := s.Store.DeleteUser(ctx, userID); err != nil {
		return err
	}

	if actorID == userID {
		return s.Audit(ctx, store.AuditEntry{Action: "account.delete", TargetID: userID})
	}

	return s.Audit(
		ctx,
		store.AuditEntry{ActorID: actorID, Action: "admin.user_delete", TargetID: userID},
	)
}
