package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/web"
)

// The JSON account API is for the Account dialog of the shared header on
// every keyforge.cards site. A site calls it with fetch and
// credentials: "include". The kf_session cookie is the credential; CORS
// allows only the keyforge.cards origins; the cross-origin check guards
// every write.
//
//	GET    /api/me                 the profile, identities and links
//	PATCH  /api/me                 {"name": "..."}
//	PUT    /api/me/avatar          {"card": "<card id>"}
//	PUT    /api/me/settings        {"key": "theme", "value": "dis"}; "" removes it
//	DELETE /api/me                 {"confirm": "delete"}; needs a recent sign-in
//	GET    /api/avatars?q=         card art search
//	DELETE /api/identities/{id}    remove a sign-in method
//	POST   /api/logout             sign out this browser
//	POST   /api/logout-all         sign out everywhere
//	GET    /api/export             the data export (JSON)
//	POST   /api/view               count a page view (ADR 0002); no sign-in needed
//
// An expired access token gives 401 {"error": "expired"}: POST /refresh
// with credentials, then call again.
func (s *Server) apiRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/me", s.cors(s.apiAuthed(s.apiMe)))
	mux.HandleFunc("PATCH /api/me", s.cors(s.apiAuthed(s.apiSetName)))
	mux.HandleFunc("DELETE /api/me", s.cors(s.apiAuthed(s.apiDelete)))
	mux.HandleFunc("PUT /api/me/avatar", s.cors(s.apiAuthed(s.apiSetAvatar)))
	mux.HandleFunc("PUT /api/me/username", s.cors(s.apiAuthed(s.apiSetUsername)))
	mux.HandleFunc("PUT /api/me/settings", s.cors(s.apiAuthed(s.apiSetSetting)))
	mux.HandleFunc("GET /api/avatars", s.cors(s.apiAuthed(s.apiAvatars)))
	mux.HandleFunc("DELETE /api/identities/{id}", s.cors(s.apiAuthed(s.apiUnlink)))
	mux.HandleFunc("POST /api/logout", s.cors(s.apiLogout))
	mux.HandleFunc("POST /api/logout-all", s.cors(s.apiAuthed(s.apiLogoutAll)))
	mux.HandleFunc("GET /api/export", s.cors(s.apiAuthed(s.apiExport)))
	mux.HandleFunc("POST /api/view", s.cors(s.apiView))
	mux.HandleFunc("OPTIONS /api/", s.cors(nil))
	s.extensionRoutes(mux)
}

// cors answers CORS for the allowed origins only, with credentials. A nil
// handler answers a preflight.
func (s *Server) cors(next http.HandlerFunc) http.HandlerFunc {
	allowed := s.origins()
	policy := client.OriginPolicy{Origins: allowed, Dev: s.o.Dev}

	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Vary", "Origin")

		if o := r.Header.Get("Origin"); policy.Allows(o) {
			h.Set("Access-Control-Allow-Origin", o)
			h.Set("Access-Control-Allow-Credentials", "true")
		}

		if next == nil || r.Method == http.MethodOptions {
			if h.Get("Access-Control-Allow-Origin") != "" {
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE")
				h.Set("Access-Control-Allow-Headers", "Content-Type")
				h.Set("Access-Control-Max-Age", "600")
			}

			w.WriteHeader(http.StatusNoContent)

			return
		}

		next(w, r)
	}
}

type apiHandler func(w http.ResponseWriter, r *http.Request, c *client.Claims, sess store.Session)

func (s *Server) apiAuthed(next apiHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, sess, err := s.current(r)

		switch {
		case err == nil:
			s.keepHint(w, r)
			next(w, r, c, sess)
		case errors.Is(err, client.ErrExpired):
			writeJSON(
				w,
				http.StatusUnauthorized,
				map[string]string{"error": "expired", "refresh": s.client.RefreshFetchURL()},
			)
		default:
			// A stale hint would make the sites ask on every page.
			s.dropHint(w, r)
			writeJSON(
				w,
				http.StatusUnauthorized,
				map[string]string{"error": "signed_out", "signIn": s.o.BaseURL + "/"},
			)
		}
	}
}

type apiAvatar struct {
	Card  string `json:"card"`
	Title string `json:"title,omitempty"`
	Image string `json:"image"`
	Crop  [3]int `json:"crop"`
	Style string `json:"style"`
}

func avatarJSON(a *client.Avatar, title string) *apiAvatar {
	if a == nil {
		return nil
	}

	return &apiAvatar{
		Card:  a.CardID,
		Title: title,
		Image: a.ImageURL(),
		Crop:  a.Crop,
		Style: a.ImageStyle(),
	}
}

// apiLinkOption is a sign-in method that the account can add: a form POST
// to Start with intent=link starts it.
type apiLinkOption struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Start string `json:"start"`
}

type apiIdentity struct {
	ID            string    `json:"id"`
	Provider      string    `json:"provider"`
	Label         string    `json:"label"`
	Email         string    `json:"email,omitempty"`
	EmailVerified bool      `json:"emailVerified"`
	Name          string    `json:"name,omitempty"`
	LastUsed      time.Time `json:"lastUsed"`
}

func (s *Server) apiMe(w http.ResponseWriter, r *http.Request, c *client.Claims, _ store.Session) {
	p, err := s.svc.Profile(r.Context(), c.Subject)
	if err != nil {
		s.apiFail(w, "load the profile", err)

		return
	}

	ids := make([]apiIdentity, 0, len(p.Identities))
	linked := []string{}

	for _, id := range p.Identities {
		linked = append(linked, id.Provider)
		ids = append(ids, apiIdentity{ID: id.ID, Provider: id.Provider,
			Label: s.providerLabel(id.Provider), Email: id.Email,
			EmailVerified: id.EmailVerified, Name: id.Name, LastUsed: id.LastUsedAt})
	}

	linkable := []string{}
	options := []apiLinkOption{}

	if s.signInOn() {
		for _, b := range s.buttons() {
			if !slices.Contains(linked, b.ID) {
				linkable = append(linkable, b.ID)
				options = append(options, apiLinkOption{
					ID: b.ID, Label: b.Label, Start: s.o.BaseURL + "/start/" + b.ID,
				})
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":       p.User.ID,
			"name":     p.User.Name,
			"username": p.User.Username,
			"avatar":   avatarJSON(s.svc.AvatarOf(p.User), ""),
			"admin":    s.svc.IsAdmin(p.User.ID),
			// The sites show the links of a role with it (mklv-ui
			// data-mk-role). Each site checks the role in the token again.
			"roles": append([]string{}, p.User.Roles...),
		},
		"settings":    settingsJSON(p.User.Settings),
		"identities":  ids,
		"linkable":    linkable,
		"linkOptions": options,
		"email":       s.o.EmailOn && s.signInOn(),
		"fresh":       authFresh(c, s.now),
		"urls": map[string]string{
			"account":   s.accountHome(),
			"signOut":   s.o.BaseURL + "/logout",
			"export":    s.o.BaseURL + "/api/export",
			"privacy":   web.PrivacyURL,
			"terms":     web.TermsURL,
			"reauth":    s.client.StepUpURL(s.accountHome()),
			"linkEmail": s.o.BaseURL + "/link/email",
		},
	})
}

func (s *Server) apiFail(w http.ResponseWriter, what string, err error) {
	s.log.Error(what, "error", err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
}

func decodeBody(r *http.Request, v any) bool {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()

	return d.Decode(v) == nil
}

func (s *Server) apiSetName(
	w http.ResponseWriter,
	r *http.Request,
	c *client.Claims,
	sess store.Session,
) {
	var body struct {
		Name string `json:"name"`
	}

	if !decodeBody(r, &body) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})

		return
	}

	u, err := s.svc.SetName(r.Context(), c.Subject, body.Name)
	if err != nil {
		s.apiFail(w, "save the name", err)

		return
	}

	s.reissue(w, r, sess)
	writeJSON(w, http.StatusOK, map[string]string{"name": u.Name})
}

func (s *Server) apiSetAvatar(
	w http.ResponseWriter,
	r *http.Request,
	c *client.Claims,
	sess store.Session,
) {
	var body struct {
		Card string `json:"card"`
	}

	if !decodeBody(r, &body) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})

		return
	}

	u, err := s.svc.SetAvatar(r.Context(), c.Subject, body.Card)
	if errors.Is(err, auth.ErrUnknownCard) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown_card"})

		return
	}

	if err != nil {
		s.apiFail(w, "save the avatar", err)

		return
	}

	s.reissue(w, r, sess)
	writeJSON(w, http.StatusOK, map[string]any{"avatar": avatarJSON(s.svc.AvatarOf(u), "")})
}

func (s *Server) apiAvatars(
	w http.ResponseWriter,
	r *http.Request,
	_ *client.Claims,
	_ store.Session,
) {
	out := []*apiAvatar{}
	for _, c := range s.searchAvatars(r.URL.Query().Get("q")) {
		out = append(out, avatarJSON(c.Avatar, c.Title))
	}

	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

func (s *Server) apiUnlink(
	w http.ResponseWriter,
	r *http.Request,
	c *client.Claims,
	_ store.Session,
) {
	err := s.svc.Unlink(r.Context(), c.Subject, r.PathValue("id"))

	switch {
	case errors.Is(err, store.ErrLastIdentity):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "last_identity"})
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	case err != nil:
		s.apiFail(w, "remove a sign-in method", err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) apiLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := s.claims(r); c != nil && (err == nil || errors.Is(err, client.ErrExpired)) {
		if err := s.svc.Logout(r.Context(), c.Session); err != nil {
			s.apiFail(w, "revoke a session", err)

			return
		}
	}

	s.clearSession(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiLogoutAll(
	w http.ResponseWriter,
	r *http.Request,
	c *client.Claims,
	_ store.Session,
) {
	if err := s.svc.LogoutAll(r.Context(), c.Subject); err != nil {
		s.apiFail(w, "revoke the sessions", err)

		return
	}

	s.clearSession(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiExport(
	w http.ResponseWriter,
	r *http.Request,
	c *client.Claims,
	_ store.Session,
) {
	s.sendExport(w, r, c.Subject)
}

func (s *Server) apiDelete(
	w http.ResponseWriter,
	r *http.Request,
	c *client.Claims,
	_ store.Session,
) {
	var body struct {
		Confirm string `json:"confirm"`
	}

	if !decodeBody(r, &body) || body.Confirm != "delete" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "confirm"})

		return
	}

	if !authFresh(c, s.now) {
		writeJSON(
			w,
			http.StatusForbidden,
			map[string]string{
				"error":  "reauth",
				"reauth": s.client.StepUpURL(s.accountHome()),
			},
		)

		return
	}

	pending, err := s.deleteAccount(r.Context(), c.Subject, c.Subject)
	if err != nil {
		s.apiFail(w, "delete an account", err)

		return
	}

	s.clearSession(w)

	if len(pending) > 0 {
		writeJSON(
			w,
			http.StatusAccepted,
			map[string]any{"pending": pending, "note": pendingNote(pending)},
		)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// accountHome is the account page that the menu of each site links to: the
// page of the cookie domain, which combines the settings of every site, or
// the page of login without a cookie domain.
func (s *Server) accountHome() string {
	if d := strings.TrimPrefix(s.o.CookieDomain, "."); d != "" {
		return "https://" + d + "/account"
	}

	return s.o.BaseURL + "/account"
}

// apiSetUsername sets the user name. A bad, reserved or taken name is a 400
// with the error code of the account page: ubad, ureserved or utaken.
func (s *Server) apiSetUsername(
	w http.ResponseWriter,
	r *http.Request,
	c *client.Claims,
	sess store.Session,
) {
	var body struct {
		Username string `json:"username"`
	}

	if !decodeBody(r, &body) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})

		return
	}

	u, err := s.svc.SetUsername(r.Context(), c.Subject, body.Username)

	code := ""

	switch {
	case errors.Is(err, auth.ErrBadUsername):
		code = "ubad"
	case errors.Is(err, auth.ErrReservedUsername):
		code = "ureserved"
	case errors.Is(err, auth.ErrUsernameTaken):
		code = "utaken"
	case err != nil:
		s.apiFail(w, "save the user name", err)

		return
	}

	if code != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": code})

		return
	}

	s.reissue(w, r, sess)
	writeJSON(w, http.StatusOK, map[string]string{"username": u.Username})
}

func settingsJSON(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}

	return m
}

// apiSetSetting sets one setting of the person (auth.Settings). An unknown
// key or a bad value is a 400 {"error": "bad_setting"}.
func (s *Server) apiSetSetting(
	w http.ResponseWriter,
	r *http.Request,
	c *client.Claims,
	_ store.Session,
) {
	var body struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}

	if !decodeBody(r, &body) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})

		return
	}

	u, err := s.svc.SetSetting(r.Context(), c.Subject, body.Key, body.Value)
	if errors.Is(err, auth.ErrBadSetting) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_setting"})

		return
	}

	if err != nil {
		s.apiFail(w, "save a setting", err)

		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"settings": settingsJSON(u.Settings)})
}
