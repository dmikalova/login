package server

import (
	"net/http"
	"slices"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/discordroles"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/web"
)

// discordSync reads the setup of the Discord role sync for the roles page.
// A failed Discord lookup shows as an error, with the stored setup.
func (s *Server) discordSync(r *http.Request) (web.DiscordSync, error) {
	ctx := r.Context()
	bot := s.o.DiscordBot
	v := web.DiscordSync{On: bot.On(), SiteRoles: client.DiscordRoles}

	guilds, err := s.svc.Store.DiscordGuilds(ctx)
	if err != nil {
		return v, err
	}

	links, err := s.svc.Store.DiscordRoleLinks(ctx)
	if err != nil {
		return v, err
	}

	if v.On {
		botGuilds, err := bot.Guilds(ctx)
		if err != nil {
			s.log.Warn("list the Discord servers of the bot", "error", err)
			v.Error = "Discord did not answer, so the servers and roles of the bot are missing."
		}

		for _, g := range botGuilds {
			if !slices.ContainsFunc(
				guilds,
				func(x store.DiscordGuild) bool { return x.ID == g.ID },
			) {
				v.Addable = append(v.Addable, web.DiscordOption{ID: g.ID, Name: g.Name})
			}
		}
	}

	for _, g := range guilds {
		vg := web.DiscordGuild{ID: g.ID, Name: g.Name, Enabled: g.Enabled}

		for _, l := range links {
			if l.GuildID == g.ID {
				vg.Links = append(vg.Links, web.DiscordLink{
					DiscordRoleID:   l.DiscordRoleID,
					DiscordRoleName: l.DiscordRoleName,
					Role:            l.Role,
				})
			}
		}

		if v.On && v.Error == "" {
			roles, err := bot.Roles(ctx, g.ID)
			if err != nil {
				s.log.Warn("list the Discord roles of a server", "guild", g.ID, "error", err)
				v.Error = "Discord did not give the roles of " + g.Name + ". Is the bot still a member?"
			}

			for _, dr := range roles {
				vg.Roles = append(vg.Roles, web.DiscordOption{ID: dr.ID, Name: dr.Name})
			}
		}

		v.Guilds = append(v.Guilds, vg)
	}

	return v, nil
}

// adminDiscordAdd sets up a server of the bot. It starts enabled.
func (s *Server) adminDiscordAdd(w http.ResponseWriter, r *http.Request) {
	id := r.FormValue("guild_id")

	guilds, err := s.o.DiscordBot.Guilds(r.Context())
	if err != nil {
		s.fail(w, r, "list the Discord servers of the bot", err)

		return
	}

	i := slices.IndexFunc(guilds, func(g discordroles.Guild) bool { return g.ID == id })
	if i < 0 {
		http.Error(w, "the bot is not a member of that server", http.StatusBadRequest)

		return
	}

	g := store.DiscordGuild{ID: id, Name: guilds[i].Name, Enabled: true}
	if err := s.svc.Store.SaveDiscordGuild(r.Context(), g); err != nil {
		s.fail(w, r, "add a Discord server", err)

		return
	}

	s.discordDone(w, r, "admin.discord_guild_add", map[string]string{"guild": id, "name": g.Name})
}

// adminDiscordEnable turns the roles of a server on or off.
func (s *Server) adminDiscordEnable(w http.ResponseWriter, r *http.Request) {
	g, ok := s.discordGuild(w, r)
	if !ok {
		return
	}

	g.Enabled = r.FormValue("enabled") == "true"
	if err := s.svc.Store.SaveDiscordGuild(r.Context(), g); err != nil {
		s.fail(w, r, "switch a Discord server", err)

		return
	}

	on := "false"
	if g.Enabled {
		on = "true"
	}

	s.discordDone(
		w,
		r,
		"admin.discord_guild_enable",
		map[string]string{"guild": g.ID, "enabled": on},
	)
}

// adminDiscordDelete removes a server and its links.
func (s *Server) adminDiscordDelete(w http.ResponseWriter, r *http.Request) {
	g, ok := s.discordGuild(w, r)
	if !ok {
		return
	}

	if err := s.svc.Store.DeleteDiscordGuild(r.Context(), g.ID); err != nil {
		s.fail(w, r, "remove a Discord server", err)

		return
	}

	s.discordDone(
		w,
		r,
		"admin.discord_guild_delete",
		map[string]string{"guild": g.ID, "name": g.Name},
	)
}

// adminDiscordLinkAdd links a Discord role of a server to a site role. The
// Discord role must be a role of the server now, and the site role must be
// one that a Discord role may give.
func (s *Server) adminDiscordLinkAdd(w http.ResponseWriter, r *http.Request) {
	g, ok := s.discordGuild(w, r)
	if !ok {
		return
	}

	role, droleID := r.FormValue("role"), r.FormValue("discord_role_id")
	if !slices.Contains(client.DiscordRoles, role) {
		http.Error(w, "a Discord role cannot give that role", http.StatusBadRequest)

		return
	}

	roles, err := s.o.DiscordBot.Roles(r.Context(), g.ID)
	if err != nil {
		s.fail(w, r, "list the Discord roles of a server", err)

		return
	}

	i := slices.IndexFunc(roles, func(x discordroles.Role) bool { return x.ID == droleID })
	if i < 0 {
		http.Error(w, "the server has no such role", http.StatusBadRequest)

		return
	}

	l := store.DiscordRoleLink{
		GuildID: g.ID, DiscordRoleID: droleID, DiscordRoleName: roles[i].Name, Role: role,
	}
	if err := s.svc.Store.AddDiscordRoleLink(r.Context(), l); err != nil {
		s.fail(w, r, "add a Discord role link", err)

		return
	}

	s.discordDone(w, r, "admin.discord_link_add", linkDetail(l))
}

// adminDiscordLinkDelete removes a link.
func (s *Server) adminDiscordLinkDelete(w http.ResponseWriter, r *http.Request) {
	g, ok := s.discordGuild(w, r)
	if !ok {
		return
	}

	l := store.DiscordRoleLink{
		GuildID: g.ID, DiscordRoleID: r.FormValue("discord_role_id"), Role: r.FormValue("role"),
	}
	if err := s.svc.Store.DeleteDiscordRoleLink(r.Context(), l); err != nil {
		s.fail(w, r, "remove a Discord role link", err)

		return
	}

	s.discordDone(w, r, "admin.discord_link_delete", linkDetail(l))
}

func linkDetail(l store.DiscordRoleLink) map[string]string {
	return map[string]string{
		"guild": l.GuildID, "discord_role": l.DiscordRoleID,
		"discord_role_name": l.DiscordRoleName, "role": l.Role,
	}
}

// discordGuild finds the set-up server of the path. It reports false after
// it wrote a response.
func (s *Server) discordGuild(w http.ResponseWriter, r *http.Request) (store.DiscordGuild, bool) {
	guilds, err := s.svc.Store.DiscordGuilds(r.Context())
	if err != nil {
		s.fail(w, r, "list the Discord servers", err)

		return store.DiscordGuild{}, false
	}

	for _, g := range guilds {
		if g.ID == r.PathValue("id") {
			return g, true
		}
	}

	http.NotFound(w, r)

	return store.DiscordGuild{}, false
}

// discordDone writes the audit log and goes back to the sync section.
func (s *Server) discordDone(
	w http.ResponseWriter,
	r *http.Request,
	action string,
	detail map[string]string,
) {
	s.auditAdmin(r, client.UserFrom(r.Context()).ID, action, "", detail)
	http.Redirect(w, r, s.adminBase(r)+"/roles#discord", http.StatusSeeOther)
}
