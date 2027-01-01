package web

import (
	"time"

	"github.com/dmikalova/mklv-ui/layout"

	"github.com/dmikalova/login/client"
)

// The site-wide legal pages on keyforge.cards. They cover the accounts too.
const (
	// PrivacyURL is the privacy policy of all the keyforge.cards sites.
	PrivacyURL = "https://keyforge.cards/privacy"
	// TermsURL is the terms of use of all the keyforge.cards sites.
	TermsURL = "https://keyforge.cards/terms"
)

// Me is the signed-in user of a page, or nil.
type Me struct {
	ID   string
	Name string
	// Username is the unique user name, or "".
	Username string
	Avatar   *client.Avatar
	Admin    bool
	// AccountURL is the account page. Default: /account on the same host.
	AccountURL string
}

// ProviderButton is one sign-in provider on a page.
type ProviderButton struct {
	ID    string
	Label string
}

// SignInView is the sign-in page.
type SignInView struct {
	Me        *Me
	Return    string
	ReAuth    bool
	Providers []ProviderButton
	Email     bool
	// Off is true when no provider works yet.
	Off   bool
	Error string
}

// MessageView is a page with a title and a message, such as "check your
// email" or an error.
type MessageView struct {
	Title   string
	Message string
	// Link is an optional link back.
	Link     string
	LinkText string
	// Note is an optional second paragraph, such as a pending step.
	Note string
}

// EmailLandingView is the page of an email link. The link does not sign in
// on GET, so a mail scanner that opens it uses nothing.
type EmailLandingView struct {
	Token string
}

// EmailConfirmView asks to confirm a sign-in from a link that opened in
// another browser than the one that asked for it.
type EmailConfirmView struct {
	Masked string
	Ticket string
}

// IdentityRow is one linked sign-in method.
type IdentityRow struct {
	ID       string
	Provider string
	Label    string
	Detail   string
	LastUsed time.Time
}

// AvatarChoice is one card of an avatar search.
type AvatarChoice struct {
	CardID string
	Title  string
	Avatar *client.Avatar
}

// AccountView is the account page.
type AccountView struct {
	Me         Me
	Identities []IdentityRow
	// Linkable are the providers that the user can still link.
	Linkable []ProviderButton
	Email    bool
	Query    string
	Results  []AvatarChoice
	Notice   string
	Error    string
	// TypedUsername is the user name of a failed save, to show it again.
	TypedUsername string
	// Fresh is true when the sign-in is recent enough to delete.
	Fresh bool
	// AccountURL is the absolute URL of this page.
	AccountURL string
	// ReAuthURL signs in again and comes back.
	ReAuthURL string
	// Tokens is the section of the personal tokens, or nil for a domain
	// without them.
	Tokens *TokensView
}

// TokensView is the section of the personal tokens on the account page.
type TokensView struct {
	Rows []TokenRow
	// Scopes are the scopes that the user can give.
	Scopes []ScopeChoice
	// FormID is the ID of the token that the form makes, so the form makes
	// only one.
	FormID   string
	Expiries []ExpiryChoice
	// DefaultDay is the start value of the custom date, such as 2027-03-31.
	DefaultDay string
	MaxName    int
}

// ExpiryChoice is one lifetime of the form of a new token.
type ExpiryChoice struct {
	Days    int
	LastDay string
	Default bool
}

// TokenRow is one personal token.
type TokenRow struct {
	ID    string
	Name  string
	Scope string
	// LastUsed is zero for a token without a use.
	LastUsed time.Time
	// LastDay is the last UTC day of the token, or zero if it never ends.
	LastDay time.Time
	Ended   bool
}

// Never reports whether the token never ends.
func (t TokenRow) Never() bool { return t.LastDay.IsZero() }

// LastUsedText is the time of the last use for people to read.
func (t TokenRow) LastUsedText() string {
	if t.LastUsed.IsZero() {
		return "Never"
	}

	return t.LastUsed.UTC().Format("2006-01-02 15:04")
}

// ScopeChoice is one scope of the form of a new token.
type ScopeChoice struct {
	Name        string
	Description string
}

// NewTokenView is the page of a new personal token.
type NewTokenView struct {
	Row        TokenRow
	Token      string
	AccountURL string
}

// LogoutView is the sign-out page.
type LogoutView struct {
	Return string
}

// UsernameValue is the value of the user name box: the name that a failed
// save had, or the saved name.
func (v AccountView) UsernameValue() string {
	if v.TypedUsername != "" {
		return v.TypedUsername
	}

	return v.Me.Username
}

// reader is the header state of a page with a signed-in user, so the
// header shows the avatar in the first paint. A page without a user leaves
// the state to the browser.
func (m *Me) reader() *layout.Reader {
	if m == nil || m.ID == "" {
		return nil
	}

	account := m.AccountURL
	if account == "" {
		account = "/account"
	}

	return &layout.Reader{
		SignedIn:   true,
		Name:       m.Name,
		Image:      m.Avatar.ImageURL(),
		Style:      m.Avatar.ImageStyle(),
		Admin:      m.Admin,
		AccountURL: account,
	}
}
