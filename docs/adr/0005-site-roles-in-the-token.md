# 0005: Give site roles on the admin hub and put them in the token

Status: accepted (2026-12-13).

## Context

The rulings review on learn.keyforge.cards needs two kinds of users: judges,
who draft and approve rulings, and editors, who edit the wording. The login
service knew only one kind: the admins of the allowlist in the config. A
site had no way to give a user rights on that site.

## Decision

**An admin gives site roles to a user on the admin hub. The login service
stores them on the user and puts them in the access token. A site checks
them offline with the client package.**

- The roles are fixed in `client.Roles`. The first ones were
  `rulings-judge` and `rulings-editor`. On 2026-12-20 the rulings roles
  became the `codex-*` roles: see the rename section. Add a role there, with its description in
  `roleDescriptions`. A role is site wide: every keyforge.cards site can
  check it.
- The Roles page of the admin hub lists each role and its users. An admin
  adds a user by user ID, email or user name, and removes a user. The Users
  page also shows the roles of a user as checkboxes. Both ignore a role that
  is not in the list. Each domain has its own admin hub with its own roles
  (ADR 0008).
- The roles are the `roles` column (`text[]`) of `login.users`. Only
  `Store.SetRoles` changes them. A profile update keeps them.
- The access token has the claim `rol` with the roles. A role change reaches
  a site at the next refresh of the token, within 15 minutes.
- `client.RequireRole` lets a user with at least one of the roles through.
  It needs no recent sign-in, unlike `RequireAdmin`: a role gives rights on
  site content, not on accounts.
- Each change writes the audit log (`admin.user_roles`). The account export
  has the roles.
- An admin is not a judge or an editor by default. An admin gives the role
  to the admin's own account.

## Consequences

- A site does not call the login service to check a role.
- A removed role keeps working until the token expires: at most 15 minutes.
- A new role needs a release of the client package, and a site update to
  use it.

## Rename to codex-* (2026-12-20)

The rulings manager became Codex, so the `rulings-*` roles became
`codex-*` roles, such as `codex-judge`.

- `client.LegacyRoles` maps each old name to its new name.
- At start the login service renames the old names in `login.users.roles`.
  The statement is idempotent, so each start runs it.
- A token from before the rename reads with the new names, so no user
  loses a role while the old tokens expire.
- Remove `LegacyRoles` and the rename at start when no stored role and no
  site uses an old name.
