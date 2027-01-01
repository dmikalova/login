package web

import (
	"context"

	kfui "github.com/dmikalova/keyforge-ui"
	"github.com/dmikalova/mklv-ui/assets"
	"github.com/dmikalova/mklv-ui/icons"
	"github.com/dmikalova/mklv-ui/layout"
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
}

// KeyforgeCards is the brand of login.keyforge.cards and of the admin hub.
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
}

// MklvTech is the brand of login.mklv.tech. Its account is the same account
// as on keyforge.cards, so the texts with an effect there name that domain.
var MklvTech = &Brand{
	Site:       mklvSite(),
	Name:       "mklv.tech",
	Title:      "Login to mklv.tech",
	Home:       "https://mklv.tech",
	ExportFile: "mklv-account.json",
	UsernameHelp: "The sites show it as your name. This account is also your keyforge.cards " +
		"account, so the name changes there too. It has 3 to 20 letters, digits, - and _.",
	ExportHelp: "The file also has the data that the sites keep for your account, on " +
		"mklv.tech and on keyforge.cards.",
	DeleteHelp: "This account is also your keyforge.cards account. This deletes the account and " +
		"its data at once, with the data that the sites of both domains keep for it. It signs " +
		"you out everywhere. You cannot undo it.",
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

// mklvSite is the frame of the mklv.tech pages. It has the themes and the
// theme cookie of the mklv.tech tools, so a theme choice is the same there.
func mklvSite() *layout.Site {
	const domain = client.MklvTech

	bundle, err := theme.NewBundle(theme.Config{
		Default: "slate",
		Mode:    theme.System,
		Cookie:  theme.Cookie{Name: "mklv-theme", Domain: string(domain)},
		Themes: []theme.Spec{
			{Name: "slate", Label: "Slate", Seed: "#3f6ea8", Tertiary: "#b8762a"},
			{Name: "moss", Label: "Moss", Seed: "#4a7c59", Tertiary: "#b8762a"},
			{Name: "plum", Label: "Plum", Seed: "#7d4e8a", Tertiary: "#b8762a"},
		},
		Favicon: kfui.Favicon(),
	})
	if err != nil {
		panic(err) // The themes are fixed values.
	}

	login := domain.LoginURL()

	return &layout.Site{
		Name:        "Login",
		Title:       "Login to mklv.tech",
		Description: "Sign in to the mklv.tech sites",
		Origin:      login,
		SiteName:    string(domain),
		Parent:      layout.Link{URL: "https://" + string(domain), Label: string(domain)},
		Files:       static.New(own, static.Mount(assets.Prefix, assets.FS), bundle.Mount()),
		Theme:       bundle,
		Styles:      []string{"css/app.css"},
		Scripts:     []string{"js/pow.js"},
		Account: &layout.Account{
			Me:      login + "/api/me",
			Refresh: login + "/refresh",
			SignIn:  login + "/?return=",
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
				{URL: PrivacyURL, Label: "Privacy policy", Icon: icons.Shield},
				{URL: TermsURL, Label: "Terms of use", Icon: icons.Document},
			},
		},
	}
}
