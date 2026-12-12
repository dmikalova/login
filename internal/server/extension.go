package server

import (
	"errors"
	"net/http"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/store"
)

// The Amasser extension connects to an account in two steps:
//
//	POST /api/extension/token   from amasser.keyforge.cards with the session
//	                            cookie: a new extension token
//	POST /api/extension/access  from the extension with Authorization:
//	                            Bearer <extension token>: an access token
//	POST /api/extension/revoke  from the extension with the same header:
//	                            ends the session of the token
//
// The extension token is a session of the provider "extension". The account
// page lists it with the other sessions and can revoke it.
func (s *Server) extensionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/extension/token", s.cors(s.apiAuthed(s.extensionToken)))
	mux.HandleFunc("POST /api/extension/access", s.extensionAccess)
	mux.HandleFunc("POST /api/extension/revoke", s.extensionRevoke)
}

func (s *Server) extensionRevoke(w http.ResponseWriter, r *http.Request) {
	if !s.refreshBucket.AllowRequest(r, s.now()) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)

		return
	}

	if err := s.svc.RevokeExtensionToken(r.Context(), client.BearerToken(r)); err != nil &&
		!errors.Is(err, auth.ErrNoSession) {
		s.log.Error("revoke an extension token", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) extensionToken(
	w http.ResponseWriter,
	r *http.Request,
	_ *client.Claims,
	sess store.Session,
) {
	token, err := s.svc.NewExtensionToken(r.Context(), sess)
	if err != nil {
		s.log.Error("make an extension token", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})

		return
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func (s *Server) extensionAccess(w http.ResponseWriter, r *http.Request) {
	if !s.refreshBucket.AllowRequest(r, s.now()) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)

		return
	}

	access, u, err := s.svc.ExtensionAccess(r.Context(), client.BearerToken(r))

	switch {
	case errors.Is(err, auth.ErrNoSession):
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "signed_out"})

		return
	case err != nil:
		s.log.Error("make an extension access token", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})

		return
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"token":     access,
		"expiresIn": int(auth.AccessTTL.Seconds()),
		"user":      map[string]string{"id": u.ID, "name": u.Name, "username": u.Username},
	})
}
