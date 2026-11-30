// Unit tests for the database connection and domain login queries

import { assertEquals, assertRejects, assertThrows } from "@std/assert";
import type postgres from "postgres";
import {
  closeConnection,
  getConnection,
  getDomainLogins,
  upsertDomainLogin,
} from "../../src/db/index.ts";
import { withEnv } from "./env.ts";

const FAKE_URL = "postgres://user:pass@127.0.0.1:1/db";

Deno.test("getConnection - throws without DATABASE_URL_TRANSACTION", async () => {
  await withEnv({ DATABASE_URL_TRANSACTION: undefined }, () => {
    assertThrows(
      () => getConnection(),
      Error,
      "DATABASE_URL_TRANSACTION environment variable is required",
    );
  });
});

Deno.test("getConnection - creates one pool and reuses it", async () => {
  await withEnv(
    { DATABASE_URL_TRANSACTION: FAKE_URL, DATABASE_SCHEMA: undefined },
    async () => {
      const first = getConnection();
      assertEquals(getConnection(), first);
      await closeConnection();
    },
  );
});

Deno.test("getConnection - uses DATABASE_SCHEMA when set", async () => {
  await withEnv(
    { DATABASE_URL_TRANSACTION: FAKE_URL, DATABASE_SCHEMA: "custom" },
    async () => {
      const sql = getConnection();
      assertEquals(sql.options.connection.search_path, "custom, public");
      // Server notices are dropped, not logged
      assertEquals(sql.options.onnotice({} as postgres.Notice), undefined);
      await closeConnection();
    },
  );
});

Deno.test("closeConnection - does nothing without an open pool", async () => {
  await closeConnection();
});

// A fake tagged-template connection that records each query.
function fakeSql(rows: unknown[] = []) {
  const calls: { text: string; values: unknown[] }[] = [];
  const sql = ((strings: TemplateStringsArray, ...values: unknown[]) => {
    calls.push({ text: strings.join("?"), values });
    return Promise.resolve(rows);
  }) as unknown as postgres.Sql;
  return { sql, calls };
}

Deno.test("upsertDomainLogin - upserts the user and domain", async () => {
  const { sql, calls } = fakeSql();
  await upsertDomainLogin("user-1", "mklv.tech", sql);

  assertEquals(calls.length, 1);
  assertEquals(calls[0].values, ["user-1", "mklv.tech"]);
  assertEquals(calls[0].text.includes("ON CONFLICT (user_id, domain)"), true);
});

Deno.test("getDomainLogins - returns the user's rows", async () => {
  const row = {
    domain: "keyforge.cards",
    first_login_at: new Date(0),
    last_login_at: new Date(1),
    login_count: 2,
  };
  const { sql, calls } = fakeSql([row]);

  assertEquals(await getDomainLogins("user-2", sql), [row]);
  assertEquals(calls[0].values, ["user-2"]);
});

Deno.test("domain login queries reject without a database URL", async () => {
  await withEnv({ DATABASE_URL_TRANSACTION: undefined }, async () => {
    await assertRejects(() => upsertDomainLogin("u", "mklv.tech"));
    await assertRejects(() => getDomainLogins("u"));
  });
});
