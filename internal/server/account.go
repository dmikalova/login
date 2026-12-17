package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/avatar"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/web"
)

// searchLimit is the number of cards that an avatar search shows.
const searchLimit = 24

// The notices and errors of the account page, by query value. The page
// shows only these fixed texts, never text from the URL.
var (
	notices = map[string]string{
		"linked":   "The sign-in method is added.",
		"saved":    "Saved.",
		"avatar":   "Your avatar is changed.",
		"unlink":   "The sign-in method is removed.",
		"username": "Your user name is saved.",
	}
	errorTexts = map[string]string{
		"taken":     "That sign-in method or email belongs to another account. Sign in with it and delete that account first, or keep both.",
		"last":      "You cannot remove your only sign-in method.",
		"card":      "That card cannot be an avatar.",
		"fresh":     "Sign in again to delete the account.",
		"ubad":      "A user name has 3 to 20 letters (a-z), digits, - and _, and starts with a letter or a digit.",
		"ureserved": "That user name is reserved. Pick another one.",
		"utaken":    "Another account has that user name. Pick another one.",
	}
)

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	s.requireSession(w, r, func(c *client.Claims, _ store.Session) {
		// With a cookie domain, the account page of that domain has every
		// setting of this page. The query keeps a notice or an error code.
		if home := s.accountHome(); home != s.o.BaseURL+"/account" {
			if r.URL.RawQuery != "" {
				home += "?" + r.URL.RawQuery
			}

			http.Redirect(w, r, home, http.StatusSeeOther)

			return
		}

		v, err := s.accountView(r, c)
		if err != nil {
			s.fail(w, r, "load the account", err)

			return
		}

		s.render(w, r, http.StatusOK, web.AccountPage(v))
	})
}

func (s *Server) accountView(r *http.Request, c *client.Claims) (web.AccountView, error) {
	p, err := s.svc.Profile(r.Context(), c.Subject)
	if err != nil {
		return web.AccountView{}, err
	}

	q := r.URL.Query()
	v := web.AccountView{
		Me: web.Me{
			ID:       p.User.ID,
			Name:     p.User.Name,
			Username: p.User.Username,
			Avatar:   s.svc.AvatarOf(p.User),
			Admin:    s.svc.IsAdmin(p.User.ID),
		},
		Email:         s.o.EmailOn && s.signInOn(),
		Query:         q.Get("q"),
		Notice:        notices[q.Get("n")],
		Error:         errorTexts[q.Get("e")],
		Fresh:         authFresh(c, s.now),
		TypedUsername: q.Get("u"),
		AccountURL:    s.o.BaseURL + "/account",
		ReAuthURL:     s.client.StepUpURL(s.accountHome()),
	}

	linked := map[string]bool{}

	for _, id := range p.Identities {
		linked[id.Provider] = true
		v.Identities = append(v.Identities, web.IdentityRow{
			ID: id.ID, Provider: id.Provider, Label: s.providerLabel(id.Provider),
			Detail: identityDetail(id), LastUsed: id.LastUsedAt,
		})
	}

	if s.signInOn() {
		for _, b := range s.buttons() {
			if !linked[b.ID] {
				v.Linkable = append(v.Linkable, b)
			}
		}
	}

	if v.Query != "" {
		v.Results = s.searchAvatars(v.Query)
	}

	return v, nil
}

func identityDetail(id store.Identity) string {
	if id.Email == "" {
		return id.Name
	}

	if !id.EmailVerified {
		return id.Email + " (not verified)"
	}

	return id.Email
}

func (s *Server) searchAvatars(q string) []web.AvatarChoice {
	if s.svc.Avatars == nil || s.svc.Avatars.Current() == nil {
		return nil
	}

	var out []web.AvatarChoice

	for _, e := range s.svc.Avatars.Current().Search(q, searchLimit) {
		out = append(
			out,
			web.AvatarChoice{
				CardID: e.CardID,
				Title:  e.Title,
				Avatar: e.Avatar(avatar.CropVersion),
			},
		)
	}

	return out
}

func authFresh(c *client.Claims, now func() time.Time) bool {
	u := &client.User{AuthTime: time.Unix(c.AuthTime, 0)}

	return u.Fresh(now())
}

func (s *Server) accountName(w http.ResponseWriter, r *http.Request) {
	s.requireSession(w, r, func(c *client.Claims, sess store.Session) {
		// The account page saves the name as the person types (account.js).
		// It asks for JSON and gets a status, not a page.
		script := r.Header.Get("Accept") == "application/json"

		if _, err := s.svc.SetName(r.Context(), c.Subject, r.FormValue("name")); err != nil {
			if script {
				s.log.Error("save the name", "error", err)
				writeJSON(
					w,
					http.StatusInternalServerError,
					map[string]string{"error": "not saved"},
				)

				return
			}

			s.fail(w, r, "save the name", err)

			return
		}

		s.reissue(w, r, sess)

		if script {
			w.WriteHeader(http.StatusNoContent)

			return
		}

		http.Redirect(w, r, "/account?n=saved", http.StatusSeeOther)
	})
}

func (s *Server) accountAvatar(w http.ResponseWriter, r *http.Request) {
	s.requireSession(w, r, func(c *client.Claims, sess store.Session) {
		_, err := s.svc.SetAvatar(r.Context(), c.Subject, r.FormValue("card"))
		if errors.Is(err, auth.ErrUnknownCard) {
			http.Redirect(w, r, "/account?e=card", http.StatusSeeOther)

			return
		}

		if err != nil {
			s.fail(w, r, "save the avatar", err)

			return
		}

		s.reissue(w, r, sess)
		http.Redirect(w, r, "/account?n=avatar", http.StatusSeeOther)
	})
}

// reissue sets a new access token after a profile change, so the sites
// show the new name and avatar at once.
func (s *Server) reissue(w http.ResponseWriter, r *http.Request, sess store.Session) {
	access, err := s.svc.Access(r.Context(), sess)
	if err != nil {
		s.log.Warn("reissue the access token", "error", err)

		return
	}

	s.setSession(w, auth.Tokens{Access: access})
}

func (s *Server) accountUnlink(w http.ResponseWriter, r *http.Request) {
	s.requireSession(w, r, func(c *client.Claims, _ store.Session) {
		err := s.svc.Unlink(r.Context(), c.Subject, r.FormValue("id"))

		switch {
		case errors.Is(err, store.ErrLastIdentity):
			http.Redirect(w, r, "/account?e=last", http.StatusSeeOther)
		case errors.Is(err, store.ErrNotFound):
			http.Redirect(w, r, "/account", http.StatusSeeOther)
		case err != nil:
			s.fail(w, r, "remove a sign-in method", err)
		default:
			http.Redirect(w, r, "/account?n=unlink", http.StatusSeeOther)
		}
	})
}

// accountDelete deletes the account. It needs a sign-in in the last 15
// minutes and the word "delete".
func (s *Server) accountDelete(w http.ResponseWriter, r *http.Request) {
	s.requireSession(w, r, func(c *client.Claims, _ store.Session) {
		if !authFresh(c, s.now) {
			http.Redirect(w, r, "/account?e=fresh", http.StatusSeeOther)

			return
		}

		if r.FormValue("confirm") != "delete" {
			http.Redirect(w, r, "/account", http.StatusSeeOther)

			return
		}

		pending, err := s.deleteAccount(r.Context(), c.Subject, c.Subject)
		if err != nil {
			s.fail(w, r, "delete an account", err)

			return
		}

		s.clearSession(w)
		s.render(w, r, http.StatusOK, web.MessagePage(web.MessageView{
			Title:    "Account deleted",
			Message:  "Your account and its data are deleted. You are signed out everywhere.",
			Note:     pendingNote(pending),
			Link:     "https://keyforge.cards",
			LinkText: "Back to KF Cards",
		}, nil))
	})
}

func (s *Server) accountExport(w http.ResponseWriter, r *http.Request) {
	s.requireSession(w, r, func(c *client.Claims, _ store.Session) {
		s.sendExport(w, r, c.Subject)
	})
}

func (s *Server) sendExport(w http.ResponseWriter, r *http.Request, userID string) {
	ex, err := s.svc.Export(r.Context(), userID)
	if err != nil {
		s.fail(w, r, "export an account", err)

		return
	}

	full := fullExport{Export: ex, Sites: s.siteSections(r.Context(), userID)}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="keyforge-account.json"`)

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(full)
}

// accountUsername sets the user name of the account. A bad or taken name
// comes back to the form with the name that the person typed.
func (s *Server) accountUsername(w http.ResponseWriter, r *http.Request) {
	s.requireSession(w, r, func(c *client.Claims, sess store.Session) {
		typed := r.FormValue("username")

		_, err := s.svc.SetUsername(r.Context(), c.Subject, typed)

		code := ""

		switch {
		case errors.Is(err, auth.ErrBadUsername):
			code = "ubad"
		case errors.Is(err, auth.ErrReservedUsername):
			code = "ureserved"
		case errors.Is(err, auth.ErrUsernameTaken):
			code = "utaken"
		case err != nil:
			s.fail(w, r, "save the user name", err)

			return
		}

		if code != "" {
			http.Redirect(w, r, "/account?e="+code+"&u="+url.QueryEscape(typed)+"#username",
				http.StatusSeeOther)

			return
		}

		s.reissue(w, r, sess)
		http.Redirect(w, r, "/account?n=username#username", http.StatusSeeOther)
	})
}

// linkEmailPage is the form that adds an email address to the account. The
// account page of the cookie domain links here, since the form needs the
// proof of work of this site.
func (s *Server) linkEmailPage(w http.ResponseWriter, r *http.Request) {
	if !s.o.EmailOn || !s.signInOn() {
		http.NotFound(w, r)

		return
	}

	s.requireSession(w, r, func(_ *client.Claims, _ store.Session) {
		s.render(w, r, http.StatusOK, web.LinkEmailPage(s.meOf(r), s.accountHome()))
	})
}
