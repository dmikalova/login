package web

import (
	"context"

	"github.com/dmikalova/mklv-ui/assets"
	"github.com/dmikalova/mklv-ui/icons"
	"github.com/dmikalova/mklv-ui/layout"
	"github.com/dmikalova/mklv-ui/legal"
	"github.com/dmikalova/mklv-ui/static"
	"github.com/dmikalova/mklv-ui/theme"

	"github.com/dmikalova/login/client"
)

// Brand is what the pages of one domain show: the frame, the names and the
// texts that name the sites.
type Brand struct {
	// Site is the frame of the pages.
	Site *layout.Site
	// Name is the name of the sites, such as "KF Cards".
	Name string
	// Title is the heading of the sign-in page.
	Title string
	// Home is the URL of the home page of the domain.
	Home string
	// ExportFile is the file name of the data export.
	ExportFile string
	// UsernameHelp, ExportHelp and DeleteHelp are texts of the account page.
	UsernameHelp string
	ExportHelp   string
	DeleteHelp   string
	// RolesHelp is a text of the roles page of the admin hub.
	RolesHelp string
	// KeyforgeHub shows the sections of the admin hub whose data is only of
	// keyforge.cards.
	KeyforgeHub bool
}

// PrivacyURL is the privacy policy of the sites of the domain. It covers the
// accounts too.
func (b *Brand) PrivacyURL() string { return b.Home + legal.PrivacyPath }

// TermsURL is the terms of use of the sites of the domain.
func (b *Brand) TermsURL() string { return b.Home + legal.TermsPath }

// KeyforgeCards is the brand of login.keyforge.cards and admin.keyforge.cards.
var KeyforgeCards = &Brand{
	Site:       Site,
	Name:       "KF Cards",
	Title:      Title,
	Home:       "https://keyforge.cards",
	ExportFile: "keyforge-account.json",
	UsernameHelp: "The sites show it as your name. Your public pages use it, such as your " +
		"shared decks at decks.keyforge.cards/u/name. It has 3 to 20 letters, digits, - and _.",
	ExportHelp: "The file also has the data that the sites keep for your account, such as " +
		"your deck data on decks.keyforge.cards.",
	DeleteHelp: "This deletes your account and its data at once, with the data that the sites " +
		"keep for your account, such as your deck data. It signs you out everywhere. You cannot undo it.",
	RolesHelp: "A site role gives a user rights on every KF Cards site that checks it. " +
		"A change reaches the user within 15 minutes.",
	KeyforgeHub: true,
}

// MklvTech is the brand of login.mklv.tech and admin.mklv.tech. Its account
// also works on keyforge.cards. The texts tell about the effect on other
// sites, but the sites of mklv.tech do not name that domain.
var MklvTech = &Brand{
	Site:       mklvSite(""),
	Name:       "mklv.tech",
	Title:      "Login to mklv.tech",
	Home:       "https://mklv.tech",
	ExportFile: "mklv-account.json",
	UsernameHelp: "The sites show it as your name. This account also works on other sites of " +
		"the same person, so the name changes there too. It has 3 to 20 letters, digits, - and _.",
	ExportHelp: "The file also has the data that the other sites with this account keep " +
		"for you.",
	DeleteHelp: "This account also works on other sites of the same person. This deletes the " +
		"account and its data at once, also on those sites. It signs " +
		"you out everywhere. You cannot undo it.",
	RolesHelp: "A site role gives a user access to a mklv.tech site. An admin has each role " +
		"without an entry here. A change reaches the user within 15 minutes.",
}

// MklvTechWithHub returns MklvTech with a link to its admin hub in the menu
// of an admin.
func MklvTechWithHub(hubURL string) *Brand {
	b := *MklvTech
	b.Site = mklvSite(hubURL)

	return &b
}

type brandKey struct{}

// WithBrand returns a context whose pages have a brand.
func WithBrand(ctx context.Context, b *Brand) context.Context {
	return context.WithValue(ctx, brandKey{}, b)
}

// brandOf returns the brand of a context. The default is KeyforgeCards.
func brandOf(ctx context.Context) *Brand {
	if b, ok := ctx.Value(brandKey{}).(*Brand); ok {
		return b
	}

	return KeyforgeCards
}

// mklvSite is the frame of the mklv.tech pages. It has the default themes and
// mark of mklv-ui and the theme cookie of the mklv.tech tools, so a theme
// choice is the same there. The menu of an admin links to hubURL, if it is not
// empty.
func mklvSite(hubURL string) *layout.Site {
	const domain = client.MklvTech

	bundle, err := theme.NewBundle(theme.Config{
		Cookie: theme.Cookie{Name: "mklv-theme", Domain: string(domain)},
	})
	if err != nil {
		panic(err) // The themes are fixed values.
	}

	login, home := domain.LoginURL(), "https://"+string(domain)

	return &layout.Site{
		Name:        "Login",
		Title:       "Login to mklv.tech",
		Description: "Sign in to the mklv.tech sites",
		Origin:      login,
		SiteName:    string(domain),
		Parent:      layout.Link{URL: home, Label: string(domain)},
		Files:       static.New(own, static.Mount(assets.Prefix, assets.FS), bundle.Mount()),
		Theme:       bundle,
		Styles:      []string{"css/app.css"},
		Scripts:     []string{"js/pow.js"},
		Account: &layout.Account{
			Me:      login + "/api/me",
			Refresh: login + "/refresh",
			SignIn:  login + "/?return=",
			Admin:   hubURL,
			SignOut: login + "/api/logout",
			Hint:    domain.SignedInCookie(),
		},
		About: layout.About{
			Intro: mklvAboutText(),
			Privacy: layout.Privacy{
				Cookies: []layout.Entry{
					{
						Name:     domain.SessionCookie(),
						Purpose:  "keeps you signed in",
						Lifetime: "1 year",
					},
					{
						Name:     domain.SignedInCookie(),
						Purpose:  "marks that you are signed in",
						Lifetime: "1 year",
					},
					{
						Name:     domain.CookiePrefix() + "refresh",
						Purpose:  "renews the sign-in",
						Lifetime: "1 year",
					},
					{
						Name:     domain.CookiePrefix() + "oauth",
						Purpose:  "protects a sign-in while it runs",
						Lifetime: "10 minutes",
					},
					{
						Name:     domain.CookiePrefix() + "email",
						Purpose:  "ties an email link to your browser",
						Lifetime: "15 minutes",
					},
					{
						Name:     domain.RefreshedCookie(),
						Purpose:  "stops a redirect loop",
						Lifetime: "30 seconds",
					},
					{Name: "mklv-theme", Purpose: "keeps the theme", Lifetime: "1 year"},
				},
				Statement: "This site does not track you.",
			},
			Source: layout.Link{URL: "https://github.com/dmikalova/login", Label: "Source code"},
			Links: []layout.Link{
				{URL: home + legal.PrivacyPath, Label: "Privacy policy", Icon: icons.Shield},
				{URL: home + legal.TermsPath, Label: "Terms of use", Icon: icons.Document},
			},
		},
	}
}
