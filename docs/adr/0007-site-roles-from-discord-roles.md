# 0007: Give site roles from Discord roles

Status: accepted (2026-12-20).

## Context

The Codex roles (ADR 0005) come only from an admin. The judges of the
KeyForge community already have roles on Discord servers. An admin must
copy each change by hand. The user wants two servers: a personal server
for tests and the official KeyChain server.

## Decision

**An admin links a Discord role of a server to a site role on the admin
hub. A user with a connected Discord account gets the site roles of the
Discord roles of that user. These roles add to the manual roles.**

- The tables are `login.discord_guilds` (the server, its name and an
  enabled switch) and `login.discord_role_links` (server, Discord role,
  site role). Removing a server removes its links.
- The admin hub Roles page has the section "Discord role sync". An admin
  adds a server of the bot, turns a server on or off, removes a server,
  and adds or removes a link. The forms take the servers and the roles
  from Discord, so an admin cannot type a wrong ID. Each action writes the
  audit log (`admin.discord_*`).
- A Discord role can give only the roles in `client.DiscordRoles`. The
  service checks the list when an admin adds a link and again when it
  reads the roles. At first the list left out the editor roles, which
  publish. On 2026-12-20 the user opened it to every site role: the admin
  of a server already chooses who gets each Discord role, and a link is
  set by a login admin. On 2027-01-01 the list became the Codex roles only. A
  server admin must not give access to the tools of mklv.tech (ADR 0008).
- The roles of a user are the union of the manual roles and the roles of
  every link that matches, in every enabled server. No server has a
  precedence: a link adds roles and never takes a role away. To take a
  role away, remove the Discord role, the link, or the manual role.
- The bot reads a member with `GET /guilds/{guild}/members/{user}`. This
  call needs no privileged intent. The bot must be a member of the server.
  The token is `DISCORD_BOT_TOKEN`. Without it the links give no roles.
- The service keeps a member for 1 minute. If Discord fails, it uses a
  member up to 1 hour old. After that, the server gives no roles until
  Discord answers. A failure gives fewer roles, never more.
- The access token has the union (`rol`). A Discord change reaches a site
  at the next refresh, within 15 minutes.
- `GET /api/service/user/{id}` (client `UserByID`) and
  `GET /api/service/discord/{id}` give the union at the time of the
  request. A site calls `UserByID` before a change, so that a role that
  Discord took away stops at once. The site keeps the text of the form in
  the browser when the check fails.
- The stored roles stay manual. The account export, the Roles page lists
  and `GET /api/service/role/{role}` show only the manual roles. A list of
  every member with a Discord role needs the privileged members intent.

## Consequences

- A token refresh of a user with a Discord account makes one Discord call
  per enabled server with links, at most once a minute.
- The admin hub shows no list of the users who get a role from Discord.
- To add a server, invite the bot to it. The bot needs no permission.
