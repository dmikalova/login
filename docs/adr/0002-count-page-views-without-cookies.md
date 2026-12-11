# 0002: Count the page views without cookies

Status: accepted (2026-12-10).

## Context

The maintainer wants to know how many people use the keyforge.cards sites,
and how many different pages each person opens. The only source was the
Cloud Run request log. In one week (2026-12-03 to 2026-12-09) it held 91,312
requests to keyforge.cards hosts. About 3% were page views from people. The
rest were crawlers, link previews, Lighthouse, scanners and the maintainer.
A filter on the log needs guesses, and it cannot see a signed-in person on
two devices.

The privacy standard (project-standards ADR 0012) allows analytics only if:

- The analytics set no cookie and use no other storage on the device.
- The analytics run on the server, or count in aggregate in the first party.
- No third party gets the page views.

## Decision

**The login service counts the page views. Each page posts its path to
`POST /api/view` on login.keyforge.cards. The service keeps one row for
each visitor, page and UTC day. The visitor is a keyed hash with a random
salt of the day. The service deletes the salt after the day.**

### The page

- The `views.js` script of mklv-ui posts `{"path": "/..."}` when a page
  opens, and again when a script puts a new path in the history
  (`history.pushState`).
- The body is `text/plain`, so the browser sends no preflight.
- The post includes the cookies of keyforge.cards, so the service sees the
  `kf_session` token.
- A browser under automation (`navigator.webdriver`) posts nothing.
- A 404 page of a site (mklv-ui `layout.NotFoundView`) shows the main view
  of the site at the path that the reader asked for. Its first post has
  `"notFound": true`.
- The script sets no cookie and uses no storage.

### The visitor key

| Reader              | Key                                                    |
| ------------------- | ------------------------------------------------------ |
| With a `kf_session` | HMAC-SHA256(salt of the day, user ID), 16 bytes        |
| Without a sign-in   | HMAC-SHA256(salt of the day, IP address, browser type) |

- The salt is 32 random bytes for each UTC day, in `login.visit_salts`. The
  first instance that needs it makes it. The other instances read it.
- Cleanup deletes the salts of the past days every hour. After that, nobody
  can make a stored key again from an IP address or a user ID.
- A key does not link two days. So the service gives visitors per day, not
  unique visitors per week or month.
- An expired access token still names its user, because the service checks
  its signature. A count needs no live session. A token that fails the
  signature check has no user.

### Sign-in folds the anonymous views

When a view has a user, the service also makes the anonymous key of the
same IP address and browser type. It moves the rows of the anonymous key
of the day to the user key. So a person who signs in during a day counts
once. A person on two devices with one account counts once.

### What does not count

- A browser type of a crawler, a link preview, a test browser or an HTTP
  library (`visits.IsBot`).
- An admin: a token with the admin claim, or a user on the admin allowlist.
- A post over the limit of the client IP (120 views, then 1 each second).
- A post from an origin that is not a return host, or from the login or
  admin host. These get 403.

The service answers 204 to each post that it takes, also when it does not
count it.

### The data

`login.page_views`: day, visitor key, site host, path, views, whether a
view came with a sign-in, and whether the last view was a 404
(`not_found`). The path has no query and no fragment, and at
most 200 bytes. The row has no IP address, no user ID and no browser type.
Cleanup deletes the rows after 400 days, so a month can be compared with
the same month of the year before.

### The report

admin.keyforge.cards/traffic shows the last 30 days:

- Each day: visitors, visitors with a sign-in, page views, and the mean
  number of different pages for each visitor.
- Each site: visitor days, visitors per day, page views, and pages for each
  visitor.
- The visitor days by their number of different pages.
- The top 50 pages.
- The 404 paths, apart: the 50 paths with the most visitor days, and the
  number of 404 views. A 404 is not a page view. The other parts leave it
  out.

The rows hold no user data. So a read of the report writes no audit entry.

### Privacy

- The lawful basis is the legitimate interest of the maintainer (GDPR Art.
  6(1)(f)): to learn which pages people use. The counts need no consent,
  because they use no cookie and no storage on the device.
- During its day, the salt and a user ID or an IP address can make a key
  again. After the day, they cannot.
- An account delete leaves the rows. They have no tie to the account after
  the day.
- The privacy policy (keyforge.cards repository,
  `internal/web/legal.templ`) tells all of this.

## Consequences

- The sites need the views URL in their `layout.Account` (keyforge-ui sets
  it), and a Content Security Policy that lets them connect to
  login.keyforge.cards. They already connect to it for `/api/me`.
- A browser without JavaScript does not count. Most crawlers have no
  JavaScript, so this also removes them.
- A person whose IP address changes during the day, such as a phone on a
  mobile network, can count twice without a sign-in.
- A crawler with JavaScript and the browser type of a person counts. The
  report can be a little high.
- The service does one write for each page view. At the traffic of
  2026-12 (about 400 page views a day), this is small.

## Rejected

- **A log filter.** It needs guesses about bots, and it cannot join the
  devices of one person.
- **A cookie or a localStorage ID.** ADR 0012 does not allow it.
- **A third-party service, such as Plausible.** A third party gets the page
  views. ADR 0012 does not allow it.
- **Middleware in each site.** Each site needs a database and the token
  check. The bots that load no script count. The login service already has
  the database, the token check and the admin hub.
- **A weekly salt.** It gives weekly unique visitors, but a key then links
  the visits of seven days.
