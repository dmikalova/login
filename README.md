# login

Part of [keyforge.cards](https://github.com/dmikalova/keyforge.cards).

The accounts of keyforge.cards at
[login.keyforge.cards](https://login.keyforge.cards), and the admin hub at
[admin.keyforge.cards](https://admin.keyforge.cards). The same service gives
the accounts of mklv.tech at [login.mklv.tech](https://login.mklv.tech), and
its admin hub at [admin.mklv.tech](https://admin.mklv.tech). A Go service on
Cloud Run.

- Sign in with Google, Discord, or an email link (Amazon SES).
- One account for every keyforge.cards site. A site checks the access token
  offline with the [`client`](client) package.
- Account page: name, user name, card art avatar, sign-in methods, data
  export, sign out, sign out everywhere, and account delete. The user name
  is unique in any case. The public pages of the sites use it.
- One pool of accounts for both domains, with a session for each domain. A
  sign-in on one domain does not sign the person in on the other.
- Personal tokens with a scope, for a command line tool or an agent, on
  login.mklv.tech. All users have the same system, and the agents of the owner
  use it too.
- No third-party script, no consent banner. Accounts are for people 13 and
  over.

The design and the reasons are in
[docs/adr/0001](docs/adr/0001-go-login-with-own-sessions.md), and in
[docs/adr/0008](docs/adr/0008-a-second-domain-with-its-own-sessions.md) for
the second domain. The setup steps that need a person are in [docs/setup.md](docs/setup.md).

## Routes

login.keyforge.cards:

| Route                        | Purpose                                             |
| ---------------------------- | --------------------------------------------------- |
| `GET /?return=&reauth=1`     | Sign-in page                                        |
| `POST /start/{provider}`     | Start a Google or Discord sign-in (or a link)       |
| `GET /callback/{provider}`   | The provider comes back here                        |
| `GET /pow/challenge`         | The proof-of-work challenge of the email form       |
| `POST /email`                | Send a sign-in link                                 |
| `GET /email/verify?t=`       | The page of the link (it does not use the token)    |
| `POST /email/verify`         | Use the link                                        |
| `POST /email/confirm`        | Confirm a link that opened in another browser       |
| `GET /refresh?return=`       | New access token, then back to the site             |
| `POST /refresh`              | New access token for a script (CORS, 204 or 401)    |
| `GET /logout?return=`        | Sign-out page; `POST /logout` signs out             |
| `POST /logout-all`           | Sign out everywhere                                 |
| `GET /account`               | Account page; `POST /account/*` changes it          |
| `GET /account/export`        | All the account data as JSON, with the site data    |
| `GET /.well-known/jwks.json` | The public keys of the access tokens                |
| `POST /api/view`             | Count a page view of a site (ADR 0002)              |
| `/api/*`                     | The JSON account API (see `internal/server/api.go`) |
| `GET /health`                | Liveness                                            |
| `GET /version`               | The deployed revision                               |

login.mklv.tech has the same routes, without `/api/view`, `/api/extension/*`
and `/api/me/settings`. Its account page is `login.mklv.tech/account`.
It has these routes too, for the personal tokens (ADR 0009):

| Route                          | Purpose                                        |
| ------------------------------ | ---------------------------------------------- |
| `POST /account/tokens`         | Make a personal token; needs a recent sign-in  |
| `POST /account/tokens/revoke`  | Revoke a personal token                        |
| `POST /oauth/token`            | Trade a personal token for an access token     |

admin.keyforge.cards: overview (accounts, sign-ins per provider per day, the
site status panel), the page view counts of the sites (Traffic, ADR 0002),
user lookup with export and delete, the site roles and the Discord role sync (Roles, ADR 0005 and
ADR 0007), the audit log, the link previews and
tiles of each site, and the house themes in dark and light.
Each site keeps its own feedback on its own `/admin` pages.

admin.mklv.tech has the same guards and only the data of mklv.tech: overview
(accounts and the status of its sites), user lookup with export and delete, the
site roles of mklv.tech, and the audit log of its domain (ADR 0008). A hub does
not take a session of the other domain. The accounts are shared, so an export or
a delete on one hub is for the whole account.

## Use login on a site

A site needs no database and no secret. It needs the `client` package.

1. Add the module:

   ```sh
   go get github.com/dmikalova/login@latest
   ```

2. Make one client at start, and wrap the routes:

   ```go
   auth := client.New(client.Config{})
   origins := client.OriginPolicy{Origins: []string{"https://chains.keyforge.cards"}}
   handler := client.CrossOrigin(origins)(auth.Middleware(mux))
   ```

   - `Middleware` reads the `kf_session` cookie and checks the token against
     the cached JWKS. A page navigation with an expired token goes through
     `login.keyforge.cards/refresh` and comes back. Other requests continue
     as anonymous, and `client.StateFrom(ctx)` gives `client.Expired`.
   - `CrossOrigin` refuses a POST, PUT, PATCH or DELETE from another origin.
     Put it on every site, also for the Datastar POSTs.
   - `Middleware` also reads `Authorization: Bearer <access token>` when
     there is no cookie. The Amasser extension uses it. `CrossOrigin` lets a
     Bearer request with no cookie through, because a browser never adds
     that header to a forged request.

   A site on mklv.tech sets the domain. The client then uses
   `login.mklv.tech` and the `mklv_session` cookie, and refuses a token of
   keyforge.cards:

   ```go
   auth := client.New(client.Config{Domain: client.MklvTech})
   ```

   An account does not give access to a tool, because each person can make
   one. Check a site role on each page of a private tool.

3. Read the user in a handler:

   ```go
   if u := client.UserFrom(r.Context()); u != nil {
       // u.ID, u.Name, u.Username, u.AvatarCardID(), u.Avatar.ImageURL(), u.Admin
   }
   ```

4. Link to the account pages: `auth.SignInURL(pageURL)`,
   `auth.SignOutURL(pageURL)` and `auth.AccountURL()`. The page URL must be
   on the allowlist of return hosts (`internal/config`).

5. Show the avatar as a round crop of the card image:

   ```html
   <span class="avatar"><img src="{u.Avatar.ImageURL()}" style="{u.Avatar.ImageStyle()}" alt=""/></span>
   ```

   ```css
   .avatar { display: inline-block; width: 2rem; aspect-ratio: 1; border-radius: 50%; overflow: hidden; }
   .avatar img { display: block; max-width: none; height: auto; }
   ```

6. Protect the site's admin pages:

   ```go
   mux.Handle("/admin/", auth.RequireAdmin(adminPages))
   ```

   `RequireAdmin` needs the admin flag and a sign-in in the last 15
   minutes. It sends a stale admin to sign in again, and sets
   `X-Robots-Tag: noindex`.

   Protect the pages of a site role, such as the rulings on Codex,
   with `RequireRole`. A user needs at least one of the roles:

   ```go
   mux.Handle("/review/", auth.RequireRole(review, client.RoleCodexJudge, client.RoleCodexEditor))
   ```

   Use `u.HasRole(client.RoleCodexJudge)` inside a page. A role change
   reaches the token at the next refresh, within 15 minutes.

   Put each page of a site on mklv.tech behind its role, such as
   `client.RoleTasksUser`. A user without the role goes to a page that
   says "No access".

7. Let a program with a personal token use the API of a site on mklv.tech
   (ADR 0009). Put only the API routes behind `RequireScope`:

   ```go
   mux.Handle("/api/", auth.RequireScope(api, client.ScopeTasks, client.ScopeTasksAgents))
   ```

   A signed-in user with the role of the scope passes too. No other route
   accepts a token with a scope. If a route accepts more than one scope, read
   the scope in the handler:

   ```go
   u := client.UserFrom(r.Context())
   onlyAgentProjects := u.Scope == client.ScopeTasksAgents // "" is a browser session
   ```

8. Show the deployed version in the status panel of the hub:

   ```go
   mux.Handle("GET /version", client.VersionHandler(version))
   ```

9. Add the cookies to the privacy section of the site: `kf_session` (the
   sign-in, up to one year, renewed on each visit) and `kf_signed_in` (a
   mark of the sign-in with no ID, for the account cache of the header). On
   mklv.tech they are `mklv_session` and `mklv_signed_in`.

### The Account dialog of the shared header

The header of mklv-ui can show a person icon and an Account dialog. The
dialog calls the JSON API of the login service with
`fetch(url, {credentials: "include"})`:

- `GET /api/me` gives the name, the user name, the avatar (with `image` and
  `style`), the sign-in methods, the methods to add, and the URLs.
- `PATCH /api/me`, `PUT /api/me/avatar`, `GET /api/avatars?q=`,
  `DELETE /api/identities/{id}`, `POST /api/logout`, `POST /api/logout-all`,
  `GET /api/export` and `DELETE /api/me` do the rest.
- A 401 with `{"error": "expired"}` means: `POST /refresh` with credentials,
  then call again.

### A command line tool with a personal token

The user makes the token on `login.mklv.tech/account`. The token starts with
`mklv_pat_`. It has a name, a scope and a last day. The default is 90 days. A
token can also have no expiration: it then works until the user revokes it.

| Scope          | Access on tasks.mklv.tech             |
| -------------- | ------------------------------------- |
| `tasks`        | All the data of the user              |
| `tasks:agents` | Only the projects that agents can see |

1. Put the token in the environment or in a secret store. Do not put it in the
   arguments of a command or in a URL.
2. Trade it for an access token. `curl` reads the token from the standard
   input here, so the list of processes does not show it:

   ```sh
   printf %s "$TASKS_TOKEN" | curl -sS https://login.mklv.tech/oauth/token \
     -d grant_type=refresh_token --data-urlencode refresh_token@-
   ```

   ```json
   {"access_token": "...", "token_type": "Bearer", "expires_in": 900, "scope": "tasks:agents"}
   ```

3. Send `Authorization: Bearer <access_token>` to the site. Do not send the
   personal token to the site, and do not send a cookie.
4. Keep the access token until `expires_in` ends. Do not trade for each
   request: the trade has a rate limit.
5. If the site answers 401, trade one time more and try again.

| Answer of the trade          | Meaning                                                          |
| ---------------------------- | ---------------------------------------------------------------- |
| 400 `invalid_grant`          | The token does not work, or the user lost the role. Do not retry |
| 400 `invalid_request`        | The form has no `refresh_token`                                  |
| 400 `unsupported_grant_type` | `grant_type` is not `refresh_token`                              |
| 429 `too_many_requests`      | Wait for the seconds in `Retry-After`                            |
| 503 `unavailable`            | Try again later                                                  |

In Go, `client.TokenPath` and `client.PersonalTokenPrefix` have the values.
"Sign out everywhere" and an account delete also revoke the personal tokens.

### The Amasser extension

The extension keeps its own long token. The token is a session of the
provider `extension`: the account page lists it, and the user can revoke it.

- `POST /api/extension/token` (from amasser.keyforge.cards, with the
  session cookie) makes a new extension token.
- `POST /api/extension/access` (with `Authorization: Bearer <extension
  token>`) gives a 15-minute access token and the user. Each use keeps the
  session alive for one more year. A dead token gets 401 `signed_out`.
- `POST /api/extension/revoke` (with the same header) ends the session.

## Configuration

Cloud Run mounts the secrets as JSON at `/secrets/config.json`. A provider
without its keys is off: its button does not show, and the log has a warning.

| Key                                          | Use                                        |
| -------------------------------------------- | ------------------------------------------ |
| `DATABASE_URL_TRANSACTION`                   | The app (transaction pooler). Required.    |
| `DATABASE_URL_SESSION`                       | CI applies `db/schema.hcl` with it         |
| `KEY_ENCRYPTION_KEY`                         | Seals the signing keys; needed for sign-in |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`   | Google sign-in                             |
| `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` | Discord sign-in                            |
| `DISCORD_BOT_TOKEN`                          | The Discord role sync (ADR 0007)           |
| `SES_ROLE_ARN`                               | Email sign-in: the AWS role that may send  |
| `ADMIN_USER_IDS`                             | The admins, comma-separated user IDs       |
| `SNS_TOPIC_ARNS`                             | The SNS topics that the hook accepts       |
| `INBOX_WEBHOOK_URL`                          | The Discord webhook of the inbox notices   |

Environment: `BASE_URL`, `ADMIN_HOST`, `COOKIE_DOMAIN`, `RETURN_HOSTS`
(extra exact hosts), `INBOX_SENDERS` (the service accounts of the sites that
may post feedback), `SES_REGION`, `MAIL_FROM`, `SES_CONFIGURATION_SET`,
`DATASET_URL`, `PORT` and `DEV=true` (localhost return URLs, host-only
cookies, the hub also at `/admin`).

Three more settings are for mklv.tech:

- `MKLV_BASE_URL=https://login.mklv.tech` turns the domain on. Without it, the
  service serves only keyforge.cards.
- `MKLV_ADMIN_HOST=admin.mklv.tech` turns the admin hub of the domain on.
- `MKLV_MAIL_FROM` is the sender of its sign-in email. Without it, the email
  form does not show on login.mklv.tech.

The service has no AWS key. For email, it gets a Google ID token of its
service account from the Cloud Run metadata server, with the audience
`sts.amazonaws.com`. AWS STS trades the token for short-lived credentials of
the role in `SES_ROLE_ARN`. The role trusts only this service account
(infrastructure ADR 0012). Email sign-in does not work outside Cloud Run.

## Admin inbox

The inbox of the admin hub (`/inbox`) holds three kinds of items:

- The feedback of the sites. Each site posts its feedback form to the inbox.
- The email to `support@keyforge.cards`.
- The bounces and the complaints of the login email, with masked addresses.

The service stores each item first. Then it posts a short notice to the
Discord webhook in `INBOX_WEBHOOK_URL`: the kind, the number, the title and
a link to the item on the admin hub. The notice has no message text and no
email address. Read the item on the admin hub, then resolve it there. Each
item read, resolve and reopen writes the audit log. Cleanup deletes an item
one year after it is resolved. ADR 0003 records the design.

### Support email

Amazon SES receives the email, saves it to S3 and publishes it to an SNS
topic. SNS posts the message to `POST /hooks/sns` on the admin host. The
item keeps the sender, the subject and the text of the email. The raw email
stays in S3; the item gives its key.

The hook has no session, so it trusts only the AWS signature:

- It accepts only the topics in `SNS_TOPIC_ARNS`.
- It gets the signing certificate only from `sns.<region>.amazonaws.com`.
- It checks the RSA SHA-256 signature (SignatureVersion 2).
- It refuses a message older than 1 hour and a repeated message ID.
- It has a rate limit for each IP address and for the Discord posts.

A post that fails a check gets 403 and does not reach the inbox. The hook
drops email with a spam or virus verdict.

### Feedback of the sites

The feedback form of each site uses the `feedback.Inbox` sender of mklv-ui.
It posts JSON to `POST /hooks/feedback` on the admin host, with a Google ID
token of the service account of the site. The Cloud Run metadata server
makes the token for the audience `https://admin.keyforge.cards`. So the
sites have no shared secret. The hook takes a post only if:

- Google signed the token, and the token is for the audience and not expired.
- The token names a verified service account email in `INBOX_SENDERS`.

A reader who is signed in can ask for a follow-up. The item then keeps the
account ID. The item page links to the user lookup, which gives the address.
An account delete clears the account ID of the item. The account export has
the feedback with a follow-up.

### Search errors of the sites

The sites with a search post the counts of their search errors to
`POST /hooks/query-errors` on the admin host. The post has the same Google ID
token check as the feedback hook, with the same `INBOX_SENDERS`. A site
counts only the searches that people send, not the live typing. The body is
`{"site": "...", "errors": [{"message", "field", "count", "example"}]}`.

The store keeps one row for each error on each day for 90 days. The Traffic
page of the admin hub shows the 30 most common errors of the last 30 days.
A row has no visitor data. The example is the last query with the error.

## Developing

```sh
mage ci:fix && mage ci:check # must print ALL GREEN
mage templ                   # after editing a .templ file
```

Run it against a local Postgres:

```sh
docker run -d --name kflogin-pg -e POSTGRES_PASSWORD=login -e POSTGRES_DB=login \
  -p 127.0.0.1:55434:5432 postgres:17-alpine
docker exec kflogin-pg psql -U postgres -d login -c 'CREATE SCHEMA login'
atlas schema apply --url 'postgres://postgres:login@127.0.0.1:55434/login?sslmode=disable' \
  --to file://db/schema.hcl --dev-url docker://postgres/15/dev --schema login --auto-approve
```

Write `tmp/config.json` with `DATABASE_URL_TRANSACTION` and a
`KEY_ENCRYPTION_KEY` of 32 or more characters, then:

```sh
DEV=true BASE_URL=http://localhost:8080 go run ./cmd/login -secrets tmp/config.json
```

Add `MKLV_BASE_URL=http://mklv.localhost:8080` to serve mklv.tech too, at
that URL. Add `MKLV_ADMIN_HOST=admin.mklv.localhost` to serve its hub at
`http://mklv.localhost:8080/admin/`.

The store tests also run against Postgres when `LOGIN_TEST_DATABASE_URL` is
set to that database.

## Database

The schema is `login` in the Supabase `mklv` database. CI applies
`db/schema.hcl` with Atlas before each deploy, and refuses a drop. Apply a
drop by hand, then push. Docker must run:

```sh
mage db:diff
mage db:apply
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
