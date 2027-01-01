# 0008: Serve mklv.tech as a second domain with its own sessions

Status: accepted (2027-01-01). It replaces two lines of the consequences of
ADR 0001: "login.mklv.tech goes away" and "The `tasks` app loses its login".

## Context

The tools on mklv.tech need accounts. The first one is the task tracker
(tasks ADR 0002). The login service has the accounts, but it served only
keyforge.cards: one login host, one cookie domain and one token audience.

A browser does not send a cookie of `.keyforge.cards` to `.mklv.tech`. So a
site on mklv.tech cannot use the session of keyforge.cards.

## Decision

**One service serves both domains, with one pool of accounts. Each domain has
its own login host, cookies, token audience and sessions. A credential of one
domain is not valid on the other.**

### What the domains share

Both domains use the same users, sign-in methods, roles, admins, signing keys,
rate limits and OAuth clients. These parts are different:

| Part                                   | keyforge.cards              | mklv.tech                 |
| -------------------------------------- | --------------------------- | ------------------------- |
| Login host, and issuer of the tokens   | `login.keyforge.cards`      | `login.mklv.tech`         |
| Audience of the tokens                 | `keyforge.cards`            | `mklv.tech`               |
| Cookies                                | `kf_*` on `.keyforge.cards` | `mklv_*` on `.mklv.tech`  |
| Sessions                               | Its own                     | Its own                   |
| Return hosts                           | `config.DefaultReturnHosts` | `config.MklvReturnHosts`  |
| Redirect URIs and email links          | On its login host           | On its login host         |
| Sender of the email, and the page text | keyforge.cards              | mklv.tech                 |
| Account page                           | `keyforge.cards/account`    | `login.mklv.tech/account` |

The admin hub, the page view counter, the Amasser extension, the saved
settings and the installed app stay on keyforge.cards only.

### How the domains stay apart

- **Access token.** The issuer and the audience name the domain. The `client`
  package checks both before it checks the expiry. So a site sees a token of
  the other domain as no sign-in, not as an expired one. A site that runs an
  old `client` version makes the same check.
- **Refresh token and email token.** The store keeps the SHA-256 hash of the
  token. For mklv.tech, the text `mklv.tech` goes after the hash. A plain hash
  has 32 bytes and a hash with a tag is longer. So no input on one host can
  match a row of the other domain. A try on the wrong host does not use the
  token, and it does not revoke the session.
- **Sign-in flow and confirmation ticket.** The seal key comes from a purpose
  with the cookie prefix of the domain. A flow or a ticket of one domain does
  not open on the other. The flow, refresh and email cookies have no `Domain`
  attribute, so a browser sends them only to their own login host.
- **Requests.** Each login host has its own list of origins for CORS and for
  the cross-origin check. A site of one domain cannot post to the login host
  of the other.
- **Return URLs.** The match is exact, on the list of the domain only. No host
  is in both lists.
  A sign-in on mklv.tech with no return URL ends on `login.mklv.tech/account`,
  because the home page of mklv.tech has no account menu.
- **Host header.** It only picks one of the configured login hosts. Each URL
  comes from the config, not from the header. An unknown host gets
  keyforge.cards, as before.
- **Code.** Each login host is its own `server.Server` value, and each domain
  is its own `auth.Service` value. A route reads the cookies and the URLs from
  that value. No route chooses a domain.

### What crosses the domains on purpose

- "Sign out everywhere" ends the sessions of both domains.
- An account delete deletes the one account. The account page on mklv.tech
  says so. A data export has all the data of the account.
- A change of the user name or the avatar shows on both domains.
- "Sign out" ends only the session of its domain.

### Access

- Each person can make an account, because the pool is shared. An account gives
  no access on mklv.tech.
- Each site on mklv.tech has a site role (ADR 0005). The first one is
  `tasks-user`. An admin gives it on the admin hub.
- `client.RequireRole` refuses a user without the role. A navigation goes to
  `login.mklv.tech/no-access`, where the user can sign out. Another request
  gets 403.
- An admin has each role of mklv.tech, because the sites there are the tools of
  the admin. The service adds the roles to the token of mklv.tech only. The
  database does not hold them, so they end when the admin right ends.
- On keyforge.cards, the admin flag gives no site role. The roles of Codex say
  who is a judge or an editor, and that is not a right of an admin.
- A Discord role cannot give a role of mklv.tech (ADR 0007).

### Settings

- `MKLV_BASE_URL` turns the domain on. Without it, the service does what it
  did before this ADR.
- `MKLV_MAIL_FROM` turns the email sign-in on for mklv.tech. Without it, the
  email form does not show there. An email from `mail.keyforge.cards` would
  name the wrong site.
- A site sets `Domain: client.MklvTech` in the config of `client`. The default
  is keyforge.cards.

### No change to the database

The sessions of keyforge.cards have a hash with no tag, so they stay valid. A
deploy or a rollback signs nobody out of keyforge.cards.

## Alternatives

| Alternative                            | Why not                                                          |
| -------------------------------------- | ---------------------------------------------------------------- |
| A second login service for mklv.tech   | It makes two pools of accounts, or two services on one schema    |
| A hand-over of the session by redirect | A session on one domain would sign the person in on the other    |
| A `domain` column on the sessions      | It needs a schema change, and each query must remember the check |
| A Google client for mklv.tech          | One more project and secret, only for the name on the consent    |

## Consequences

- The Google and Discord consent pages show the name keyforge.cards, also for
  a sign-in on mklv.tech. A second client can change that later, because the
  user IDs of Google and Discord are the same for each client.
- The data export does not show the domain of a session.
- The access token on mklv.tech has the admin flag and all the site roles. A
  site on mklv.tech must put each page behind its own role.
- The saved theme of keyforge.cards does not apply on mklv.tech. That domain
  has other themes, and keeps the choice in the cookie `mklv-theme`.
- The privacy policy must name mklv.tech and the `mklv_*` cookies before
  other people use the domain.
