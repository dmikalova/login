# 0009: Personal tokens with a scope

Status: accepted (2027-01-01).

## Context

A command line tool and an agent need access to the data of a user on
tasks.mklv.tech (tasks ADR 0002). They cannot use a browser session. A session
has all the rights of the user: it can change the account, and it can carry
the admin flag.

The agents of the owner are programs too. A Google service account can
identify them, but it cannot identify the programs of another user. Two
systems need two sets of rules in each site.

The service already has a long token for the Amasser extension. That token is
a row of `sessions`, and it gives the full access token of a session.

## Decision

**A user makes a personal token on the account page. The token has a name, one
scope and an optional end date. The default is 90 days. A program trades the
token for an access token of 15 minutes that has the scope. That access token
is a different type of token. Only a route that asks for the scope accepts
it.**

**This is the one token system for all users. The agents of the owner use the
same personal tokens. They have no Google identity for the sites.**

### The personal token

- The text is `mklv_pat_` and 43 characters of the base64url alphabet (32
  random bytes). A secret scanner can find it with
  `mklv_pat_[A-Za-z0-9_-]{43}`.
- The store keeps the SHA-256 hash, with the tag of the domain (ADR 0008). The
  page shows the text one time.
- To make a token, the user needs a sign-in in the last 15 minutes (step-up).
  To revoke a token, the user needs only a session, so that a leaked token
  stops fast.
- A user has at most 50 tokens that work. A token without an end counts.
- A revoke deletes the row. An expired token stays on the page for 30 days.
- The audit log has `token.create` and `token.revoke` with the token ID and
  the scope. It does not have the name, because the log stays after an account
  delete.

### The end of a token

The form has these choices: 30 days, 90 days, 365 days, a custom date and "No
expiration". The form starts with 90 days.

- A token with an end works until the end of its last day in UTC.
- A token with no end has no value in `expires_at`. It works until the user
  revokes it, presses "Sign out everywhere", deletes the account or loses the
  site role. The cleanup keeps it.
- The form says what the risk is: if the token leaks, a person who finds it
  can use the data until the user revokes it.
- The service asks for the explicit choice "No expiration". A missing or bad
  date gives an error, so a mistake cannot make a token without an end.
- A custom date has no maximum. A maximum does not protect a user who can pick
  "No expiration". It only moves a user who wants two years to a token with no
  end, which is worse. The one limit is the year 9999, because the JSON of the
  export cannot hold a later year.
- The page shows the last use of each token, so the user can find a token that
  nothing uses. The service does not end a token because of no use.

### A form makes one token

The answer to the form is the page with the token, and not a redirect. A
redirect would need the token in a URL, a cookie or the store. So a reload
sends the form again.

Each form has the ID of the token that it makes. The ID is random and it is
not a secret. The primary key of the table refuses the same ID a second time,
and the user goes to the account page with a message. The reload cannot show
the token again. After a revoke, the ID is free, and the old form can make a
token again.

### The scopes

`client.Scopes` is the fixed list. Each scope belongs to one domain and needs
one site role.

| Scope          | Domain      | Role         | Access                       |
| -------------- | ----------- | ------------ | ---------------------------- |
| `tasks`        | `mklv.tech` | `tasks-user` | All the data of the user     |
| `tasks:agents` | `mklv.tech` | `tasks-user` | The projects that agents see |

- The login host of the domain makes and trades the token. A domain without a
  scope has no section on the account page, no form route and no trade route.
  Today that is keyforge.cards.
- An admin has the site roles of mklv.tech without a stored role (ADR 0008). So
  an admin can make and trade a token. The token stops when the admin right
  ends.
- A user without the role cannot make the token. The service checks the role
  again at each trade. If the user gets the role back, the token works again.

### The trade

`POST /oauth/token` on the login host is the refresh token grant of OAuth 2
(RFC 6749, section 6).

- The service reads the token from the form body only. A log keeps the URL.
- The personal token does not rotate. Two programs can use one token at the
  same time, and a program can lose an answer.
- The access token never lives past the end of the personal token.
- A token that is unknown, revoked, expired or from another domain gets
  `invalid_grant`.
- The limit is 30 trades at once for each IP address, and then one trade each
  2 seconds. The limit is apart from the limit of `/refresh`. So a program in
  a loop does not sign out the browser on the same address.
- The route is in front of the cross-origin check, because a program sends no
  `Origin` header. The route reads no cookie and sets no cookie. So a forged
  request of a browser has no credential to use. The route has no CORS header.

### A token with a scope is not a session

The access token of the trade has these differences. Each of the first three
stops it in each release of `client` before this ADR.

| Part        | Session access token | Access token with a scope |
| ----------- | -------------------- | ------------------------- |
| `typ`       | `JWT`                | `scoped+jwt`              |
| `aud`       | `mklv.tech`          | `scoped:mklv.tech`        |
| `sid`       | The session ID       | None                      |
| `scope`     | None                 | One scope                 |
| `adm`       | For an admin         | None                      |
| `rol`       | All the site roles   | None                      |
| `auth_time` | The last sign-in     | None                      |

- Each release of `client` refuses another `typ`, another `aud` and an empty
  `sid`. So a site with an old client sees no sign-in. `released` in
  `client/scope_test.go` is a copy of that check, and it must not change.
- `ScopedClaims` is its own Go type. It has no field for the admin flag.
- `Middleware`, `RequireUser`, `RequireRole` and `RequireAdmin` refuse the
  token. `UserFrom` gives nil.
- The account page, the account API, `/refresh` and the admin hub read only
  cookies with session tokens. So a token with a scope cannot make a token and
  cannot change the account.
- `client.RequireScope` is the only way in. A site names the scopes for each
  route. Inside, `User.Scope` has the scope, `User.Roles` has only the role of
  the scope, and `User.Admin` is false.
- `RequireScope` also lets a browser session with the role through. So one
  route can serve the page and the program. `User.Scope` is then empty.
- A request with a session cookie is a browser request. Its `Authorization`
  header does not count.

### One model of tokens

The personal tokens have their own table, `personal_tokens`. They do not use
the `sessions` table of the extension token, for these reasons:

- The refresh endpoint accepts each token of `sessions`. A stolen personal
  token in the refresh cookie would become a full browser session. A new check
  in the code cannot stop an old version that still runs during a deploy.
- A session has no name and no scope. Its end moves with each refresh.

`personal_tokens` is the model for each new token of a program. T-35 adds a
connect page for a browser extension. It can add a scope of keyforge.cards to
`client.Scopes` and call `auth.Service.NewPersonalToken`. The Amasser token
stays as it is until then.

### Sign out everywhere, delete and export

- **"Sign out everywhere" revokes the personal tokens of both domains.** A
  user presses it when they do not trust a device or a session. A token that
  stays would keep the access of a thief. The button on keyforge.cards has no
  list of tokens near it, so the user would not know. A new token costs one
  minute. The account page of mklv.tech says what the button does.
- "Sign out" keeps the tokens.
- An account delete deletes the tokens.
- The data export has the name, the scope and the times of each token. The end
  is `null` for a token with no end.

### The database

The change adds one table and changes no other table. An old version does not
read the table, so a rollback is safe. The sessions stay valid.

## Alternatives

| Alternative                                 | Why not                                                             |
| ------------------------------------------- | ------------------------------------------------------------------- |
| A `scope` claim in the normal access token  | An old client ignores the claim and sees a full session             |
| Only another audience                       | One wrong setting of a site would accept the token                  |
| A `scope` column on `sessions`              | An old version would make a browser session from the token          |
| The site asks login for each request        | It makes each request slow, and login a single point of failure     |
| `Middleware` accepts scopes from its config | One setting would open each route of the site, also the page routes |
| Keep the tokens on "Sign out everywhere"    | A thief who made a token keeps the access                           |
| A Google identity for the owner's agents    | It is a second system, and another user cannot use it               |
| An end date for each token                  | The owner does not want to replace a token each year                |
| An end after a period without use           | A program that runs rarely would stop without a clear cause         |

## Consequences

- A revoke, a lost role and an account delete stop a program after 15 minutes
  at most, plus 30 seconds for the clock skew.
- The time of the last use is the time of the last trade. A program that keeps
  its access token uses the site up to 15 minutes after it.
- During a deploy, an old instance that gets "Sign out everywhere" does not
  revoke the tokens. Press it again after the deploy.
- A token with no end that leaks gives access until the user sees it. The
  scope, the last use and the fast revoke are the controls.
- If the user goes back to the old form and sends it again, the service refuses
  it. The account page then has a new form.
- A new scope needs a release of `client`, a deploy of login and an update of
  the site.
- A site that accepts both scopes on a route must check `User.Scope`.
- The Content Security Policy of login.mklv.tech allows images from `data:`
  URLs, for the icon in the message of the Copy button.
