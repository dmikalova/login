package server

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/store"
)

// The service API is for other keyforge.cards services, not for browsers.
// The bearer of Options.ServiceSecret is the credential. Without a secret
// the API is off.
//
//	GET /api/service/discord/{id}         the user of a Discord account: ID, name, roles
//	GET /api/service/user/{id}            a user: ID, name, roles, Discord account
//	GET /api/service/discord-role/{role}  the Discord account IDs of the users with a role
//	GET /api/service/role/{role}          the users with a role: ID, name, user name
func (s *Server) serviceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+client.ServiceDiscordPath+"{id}", s.serviceAuth(s.serviceDiscord))
	mux.HandleFunc("GET "+client.ServiceDiscordRolePath+"{role}",
		s.serviceAuth(s.serviceDiscordRole))
	mux.HandleFunc("GET "+client.ServiceRolePath+"{role}", s.serviceAuth(s.serviceRole))
	mux.HandleFunc("GET "+client.ServiceUserPath+"{id}", s.serviceAuth(s.serviceUser))
}

// serviceUser gives a user with the roles at the time of the request.
func (s *Server) serviceUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	u, err := s.svc.Store.User(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "no such user", http.StatusNotFound)

		return
	}

	var ids []store.Identity
	if err == nil {
		ids, err = s.svc.Store.Identities(ctx, u.ID)
	}

	if err != nil {
		s.o.Log.Error("read a user", "error", err)
		http.Error(w, "the user could not be read", http.StatusInternalServerError)

		return
	}

	out := s.serviceUserOf(r, u)

	for _, id := range ids {
		if id.Provider == store.ProviderDiscord {
			out.DiscordID = id.Subject

			break
		}
	}

	writeJSON(w, http.StatusOK, out)
}

// serviceUserOf gives a user with the roles at the time of the request.
func (s *Server) serviceUserOf(r *http.Request, u store.User) client.ServiceUser {
	return client.ServiceUser{
		ID:       u.ID,
		Name:     u.Name,
		Username: u.Username,
		Roles:    s.svc.Roles(r.Context(), u),
		Admin:    s.svc.IsAdmin(u.ID),
	}
}

// serviceRole lists the users with a role, without their other roles.
func (s *Server) serviceRole(w http.ResponseWriter, r *http.Request) {
	users, err := s.svc.Store.UsersWithRole(r.Context(), r.PathValue("role"))
	if err != nil {
		s.o.Log.Error("list the users of a role", "error", err)
		http.Error(w, "the users could not be read", http.StatusInternalServerError)

		return
	}

	out := make([]client.ServiceUser, 0, len(users))
	for _, u := range users {
		out = append(out, client.ServiceUser{ID: u.ID, Name: u.Name, Username: u.Username})
	}

	writeJSON(w, http.StatusOK, out)
}

// serviceDiscordRole lists the Discord accounts of the users with a role.
func (s *Server) serviceDiscordRole(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	users, err := s.svc.Store.UsersWithRole(ctx, r.PathValue("role"))

	ids := []string{}

	for i := 0; err == nil && i < len(users); i++ {
		var identities []store.Identity

		identities, err = s.svc.Store.Identities(ctx, users[i].ID)
		for _, id := range identities {
			if id.Provider == store.ProviderDiscord {
				ids = append(ids, id.Subject)
			}
		}
	}

	if err != nil {
		s.o.Log.Error("list the Discord accounts of a role", "error", err)
		http.Error(w, "the users could not be read", http.StatusInternalServerError)

		return
	}

	slices.Sort(ids)
	writeJSON(w, http.StatusOK, slices.Compact(ids))
}

func (s *Server) serviceAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")

		if s.o.ServiceSecret == "" {
			http.Error(w, "the service API is off", http.StatusServiceUnavailable)

			return
		}

		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(s.o.ServiceSecret)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)

			return
		}

		next(w, r)
	}
}

// serviceDiscord finds the user who signs in with a Discord account.
func (s *Server) serviceDiscord(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	id, err := s.svc.Store.IdentityBySubject(ctx, store.ProviderDiscord, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "no user signs in with this Discord account", http.StatusNotFound)

		return
	}

	var u store.User
	if err == nil {
		u, err = s.svc.Store.User(ctx, id.UserID)
	}

	if err != nil {
		s.o.Log.Error("find a Discord user", "error", err)
		http.Error(w, "the user could not be read", http.StatusInternalServerError)

		return
	}

	writeJSON(w, http.StatusOK, s.serviceUserOf(r, u))
}
