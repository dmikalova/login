// Package web renders the pages of the login service and serves its static
// files.
package web

import (
	"embed"
	"io/fs"

	kfui "github.com/dmikalova/keyforge-ui"
	"github.com/dmikalova/mklv-ui/layout"
)

//go:embed static
var embedded embed.FS

// static is the static tree of the service: its style sheet and scripts.
var static = func() fs.FS {
	sub, err := fs.Sub(embedded, "static")
	if err != nil {
		panic(err) // The embed directive guarantees the directory.
	}

	return sub
}()

// Title is the title of the site.
const Title = "Login to keyforge.cards"

// Site is the frame of every page: the keyforge.cards header with the menu,
// the dialogs, the house themes and the static files. Every page uses it, so
// the login pages look like the other sites.
var Site = func() *layout.Site {
	s, err := kfui.NewSite(kfui.Site{
		App:     kfui.Login,
		Static:  static,
		Title:   Title,
		Intro:   aboutText(),
		Credits: []layout.Credit{kfui.CreditMasterVault},
		Server: []string{
			"Your account: the sign-in methods, the email address of each, " +
				"your name and your avatar card",
		},
		Styles:  []string{"css/app.css"},
		Scripts: []string{"js/pow.js"},
	})
	if err != nil {
		panic(err)
	}

	return s
}()

// Files are the static files under /static/ with versioned URLs.
var Files = Site.Files

// Asset returns the versioned URL of a static file.
func Asset(name string) string { return Files.Asset(name) }
