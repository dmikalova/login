# The login schema. CI applies it with Atlas before each deploy. The service
# reads and writes only this schema. It does not read auth.users.

schema "login" {
}

# One account. The avatar is a card ID and the version of the crop rule; the
# service computes the crop box.
table "users" {
  schema = schema.login

  column "id" {
    type = uuid
    null = false
  }
  # The user name: unique in any case, for the public pages of the sites,
  # such as decks.keyforge.cards/u/<name>. It is optional.
  column "username" {
    type = text
    null = true
  }
  column "avatar_card" {
    type = text
    null = true
  }
  column "avatar_crop" {
    type    = integer
    null    = false
    default = 1
  }
  # The settings of the person on every site, such as the theme. The keys
  # and the values are short strings; auth.Settings lists the keys.
  column "settings" {
    type    = jsonb
    null    = false
    default = sql("'{}'::jsonb")
  }
  # The site roles of the user, such as codex-judge. client.Roles lists
  # them. Only the admin hub changes them.
  column "roles" {
    type    = sql("text[]")
    null    = false
    default = sql("'{}'::text[]")
  }
  column "created_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }
  column "updated_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }

  primary_key {
    columns = [column.id]
  }

  index "users_username_lower" {
    unique = true
    on {
      expr = "lower(username)"
    }
  }

  check "users_username_format" {
    expr = "username IS NULL OR username ~ '^[A-Za-z0-9][A-Za-z0-9_-]{2,19}$'"
  }
}

# One way to sign in: a Google or Discord account, or an email address.
table "identities" {
  schema = schema.login

  column "id" {
    type = uuid
    null = false
  }
  column "user_id" {
    type = uuid
    null = false
  }
  column "provider" {
    type = text
    null = false
  }
  column "subject" {
    type = text
    null = false
  }
  column "email" {
    type = text
    null = true
  }
  column "email_verified" {
    type    = boolean
    null    = false
    default = false
  }
  column "name" {
    type = text
    null = true
  }
  column "created_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }
  column "last_used_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }

  primary_key {
    columns = [column.id]
  }

  foreign_key "identities_user_fk" {
    columns     = [column.user_id]
    ref_columns = [table.users.column.id]
    on_delete   = CASCADE
  }

  unique "identities_provider_subject_key" {
    columns = [column.provider, column.subject]
  }

  index "identities_user_idx" {
    columns = [column.user_id]
  }

  index "identities_verified_email_idx" {
    columns = [column.email]
    where   = "email_verified"
  }
}

# One signed-in browser. expires_at moves forward on each refresh.
table "sessions" {
  schema = schema.login

  column "id" {
    type = uuid
    null = false
  }
  column "user_id" {
    type = uuid
    null = false
  }
  column "provider" {
    type = text
    null = false
  }
  column "auth_time" {
    type = timestamptz
    null = false
  }
  column "created_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }
  column "last_used_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }
  column "expires_at" {
    type = timestamptz
    null = false
  }
  column "revoked_at" {
    type = timestamptz
    null = true
  }

  primary_key {
    columns = [column.id]
  }

  foreign_key "sessions_user_fk" {
    columns     = [column.user_id]
    ref_columns = [table.users.column.id]
    on_delete   = CASCADE
  }

  index "sessions_user_idx" {
    columns = [column.user_id]
  }
}

# The refresh tokens of a session, as SHA-256 hashes. A used token stays
# until its session ends, for reuse detection.
table "refresh_tokens" {
  schema = schema.login

  column "token_hash" {
    type = bytea
    null = false
  }
  column "session_id" {
    type = uuid
    null = false
  }
  column "created_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }
  column "used_at" {
    type = timestamptz
    null = true
  }

  primary_key {
    columns = [column.token_hash]
  }

  foreign_key "refresh_tokens_session_fk" {
    columns     = [column.session_id]
    ref_columns = [table.sessions.column.id]
    on_delete   = CASCADE
  }

  index "refresh_tokens_session_idx" {
    columns = [column.session_id]
  }
}

# The personal tokens: a user makes one for a program, with a scope (ADR 0009).
# token_hash is the SHA-256 hash of the token, with the tag of its domain. A
# revoke deletes the row. last_used_at is the time of the last trade for an
# access token. A token with no expires_at never ends. Cleanup deletes a row
# 30 days after its end.
#
# They are not rows of sessions: a token of that table can become a browser
# session through the refresh endpoint.
table "personal_tokens" {
  schema = schema.login

  column "id" {
    type = uuid
    null = false
  }
  column "user_id" {
    type = uuid
    null = false
  }
  column "token_hash" {
    type = bytea
    null = false
  }
  column "name" {
    type = text
    null = false
  }
  column "scope" {
    type = text
    null = false
  }
  column "created_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }
  column "last_used_at" {
    type = timestamptz
    null = true
  }
  column "expires_at" {
    type = timestamptz
    null = true
  }

  primary_key {
    columns = [column.id]
  }

  foreign_key "personal_tokens_user_fk" {
    columns     = [column.user_id]
    ref_columns = [table.users.column.id]
    on_delete   = CASCADE
  }

  unique "personal_tokens_hash_key" {
    columns = [column.token_hash]
  }

  index "personal_tokens_user_idx" {
    columns = [column.user_id]
  }
}

# The sign-in links of the emails, as SHA-256 hashes. Single use, 15 minutes.
table "email_tokens" {
  schema = schema.login

  column "token_hash" {
    type = bytea
    null = false
  }
  column "email" {
    type = text
    null = false
  }
  column "intent" {
    type = text
    null = false
  }
  column "link_user_id" {
    type = uuid
    null = true
  }
  column "bind_hash" {
    type = bytea
    null = true
  }
  column "return_url" {
    type = text
    null = false
  }
  column "created_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }
  column "expires_at" {
    type = timestamptz
    null = false
  }
  column "used_at" {
    type = timestamptz
    null = true
  }

  primary_key {
    columns = [column.token_hash]
  }

  foreign_key "email_tokens_link_user_fk" {
    columns     = [column.link_user_id]
    ref_columns = [table.users.column.id]
    on_delete   = CASCADE
  }

  index "email_tokens_email_idx" {
    columns = [column.email, column.created_at]
  }
}

# The used proof-of-work challenges, so a solution works once.
table "pow_spent" {
  schema = schema.login

  column "challenge_hash" {
    type = bytea
    null = false
  }
  column "expires_at" {
    type = timestamptz
    null = false
  }

  primary_key {
    columns = [column.challenge_hash]
  }
}

# The access token signing keys. The private key is sealed (AES-256-GCM)
# with the key encryption key of the config.
table "signing_keys" {
  schema = schema.login

  column "kid" {
    type = text
    null = false
  }
  column "public_key" {
    type = bytea
    null = false
  }
  column "private_key_enc" {
    type = bytea
    null = false
  }
  column "created_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }

  primary_key {
    columns = [column.kid]
  }
}

# Admin actions and security events. The user IDs have no foreign key, so
# an entry stays after the user is deleted. It holds no email address.
table "audit_log" {
  schema = schema.login

  column "id" {
    type = bigint
    null = false
    identity {
      generated = ALWAYS
    }
  }
  column "at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }
  column "actor_id" {
    type = uuid
    null = true
  }
  column "action" {
    type = text
    null = false
  }
  column "target_id" {
    type = uuid
    null = true
  }
  column "detail" {
    type    = jsonb
    null    = false
    default = "{}"
  }

  primary_key {
    columns = [column.id]
  }

  index "audit_log_target_idx" {
    columns = [column.target_id]
  }
}

# Sign-ins and sign-ups per provider per day: counts only, no user IDs.
table "daily_counts" {
  schema = schema.login

  column "day" {
    type = date
    null = false
  }
  column "provider" {
    type = text
    null = false
  }
  column "kind" {
    type = text
    null = false
  }
  column "count" {
    type    = integer
    null    = false
    default = 0
  }

  primary_key {
    columns = [column.day, column.provider, column.kind]
  }
}

# The salt of the page view counter for one UTC day. The counter makes the
# visitor key of a page view with this salt. Cleanup deletes the salt after
# its day, so nobody can make a stored key again from an IP address or a
# user ID (ADR 0002).
table "visit_salts" {
  schema = schema.login

  column "day" {
    type = date
    null = false
  }
  column "salt" {
    type = bytea
    null = false
  }

  primary_key {
    columns = [column.day]
  }
}

# The page views of one visitor on one page of one site on one UTC day. The
# visitor is a keyed hash with the salt of the day. The row holds no IP
# address, no user ID and no browser type (ADR 0002).
table "page_views" {
  schema = schema.login

  column "day" {
    type = date
    null = false
  }
  column "visitor" {
    type = bytea
    null = false
  }
  column "site" {
    type = text
    null = false
  }
  column "path" {
    type = text
    null = false
  }
  column "views" {
    type    = integer
    null    = false
    default = 0
  }
  column "signed_in" {
    type    = boolean
    null    = false
    default = false
  }
  # A 404: the site showed its main view at a path that is not a page. The
  # report lists these rows apart from the page views.
  column "not_found" {
    type    = boolean
    null    = false
    default = false
  }

  primary_key {
    columns = [column.day, column.visitor, column.site, column.path]
  }
}

# The search errors of the sites, a count for each error on each day. The
# sites post them to /hooks/query-errors. Cleanup deletes a row after 90
# days. The example is the last query with the error.
table "query_errors" {
  schema = schema.login

  column "day" {
    type = date
    null = false
  }
  column "site" {
    type = text
    null = false
  }
  column "message" {
    type = text
    null = false
  }
  column "field" {
    type    = text
    null    = false
    default = ""
  }
  column "count" {
    type    = integer
    null    = false
    default = 0
  }
  column "example" {
    type    = text
    null    = false
    default = ""
  }

  primary_key {
    columns = [column.day, column.site, column.message, column.field]
  }
}

# The inbox of the admin hub: the feedback of the sites, the email to
# support@keyforge.cards, and the bounces and complaints of the login email.
# The account of a follow-up goes to NULL when the account is deleted.
# Cleanup deletes an item one year after an admin resolves it.
table "inbox_items" {
  schema = schema.login

  column "id" {
    type = bigint
    null = false
    identity {
      generated = ALWAYS
    }
  }
  column "kind" {
    type = text
    null = false
  }
  column "site" {
    type    = text
    null    = false
    default = ""
  }
  column "title" {
    type = text
    null = false
  }
  column "body" {
    type    = text
    null    = false
    default = ""
  }
  column "fields" {
    type    = jsonb
    null    = false
    default = "[]"
  }
  column "account_id" {
    type = uuid
    null = true
  }
  column "follow_up" {
    type    = text
    null    = false
    default = ""
  }
  column "created_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }
  column "resolved_at" {
    type = timestamptz
    null = true
  }
  column "resolved_by" {
    type = uuid
    null = true
  }
  # An open item with a later time is snoozed: it leaves the open list and
  # the open count until that time.
  column "snoozed_until" {
    type = timestamptz
    null = true
  }

  primary_key {
    columns = [column.id]
  }

  foreign_key "inbox_items_account_fk" {
    columns     = [column.account_id]
    ref_columns = [table.users.column.id]
    on_delete   = SET_NULL
  }

  index "inbox_items_created_idx" {
    columns = [column.created_at]
  }

  index "inbox_items_account_idx" {
    columns = [column.account_id]
  }
}

# The deletes of the data of a deleted account on the sites that are not
# done yet (ADR 0004). The service adds a row for each site before it
# deletes the account, and removes the row when the site confirms the
# delete. A failed try sets the next try. The user ID has no foreign key:
# the user row is gone. The last error names no user data.
table "site_deletes" {
  schema = schema.login

  column "user_id" {
    type = uuid
    null = false
  }
  column "site" {
    type = text
    null = false
  }
  column "created_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }
  column "attempts" {
    type    = integer
    null    = false
    default = 0
  }
  column "next_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }
  column "last_error" {
    type    = text
    null    = false
    default = ""
  }

  primary_key {
    columns = [column.user_id, column.site]
  }

  index "site_deletes_next_idx" {
    columns = [column.next_at]
  }
}

# The Discord servers whose roles give site roles (ADR 0007). The bot of the
# service must be a member of the server. A server that is not enabled gives
# no roles, but keeps its links.
table "discord_guilds" {
  schema = schema.login

  column "guild_id" {
    type = text
    null = false
  }
  column "name" {
    type = text
    null = false
  }
  column "enabled" {
    type    = boolean
    null    = false
    default = true
  }
  column "created_at" {
    type    = timestamptz
    null    = false
    default = sql("now()")
  }

  primary_key {
    columns = [column.guild_id]
  }
}

# A link from a Discord role of a server to a site role (ADR 0007). A member
# of the server with the Discord role gets the site role in addition to the
# roles that an admin gives.
table "discord_role_links" {
  schema = schema.login

  column "guild_id" {
    type = text
    null = false
  }
  column "discord_role_id" {
    type = text
    null = false
  }
  column "discord_role_name" {
    type = text
    null = false
  }
  column "role" {
    type = text
    null = false
  }

  primary_key {
    columns = [column.guild_id, column.discord_role_id, column.role]
  }

  foreign_key "discord_role_links_guild_fk" {
    columns     = [column.guild_id]
    ref_columns = [table.discord_guilds.column.guild_id]
    on_delete   = CASCADE
  }
}
