// Unit tests for Supabase configuration

import { assertEquals, assertThrows } from "@std/assert";
import { getSupabaseClient, getSupabaseUrl } from "../../src/supabase.ts";
import { withEnv } from "./env.ts";

Deno.test("getSupabaseUrl - throws without SUPABASE_URL", async () => {
  await withEnv({ SUPABASE_URL: "https://x.supabase.co" }, async () => {
    await withEnv({ SUPABASE_URL: undefined }, () => {
      assertThrows(() => getSupabaseUrl(), Error, "SUPABASE_URL");
    });
    // The inner override restores the outer value
    assertEquals(getSupabaseUrl(), "https://x.supabase.co");
  });
});

Deno.test("getSupabaseUrl - returns SUPABASE_URL", async () => {
  await withEnv({ SUPABASE_URL: "https://x.supabase.co" }, () => {
    assertEquals(getSupabaseUrl(), "https://x.supabase.co");
  });
});

Deno.test("getSupabaseClient - throws without SUPABASE_URL", async () => {
  await withEnv(
    { SUPABASE_URL: undefined, SUPABASE_PUBLISHABLE_KEY: "key" },
    () => {
      assertThrows(() => getSupabaseClient(), Error, "Missing required");
    },
  );
});

Deno.test("getSupabaseClient - throws without SUPABASE_PUBLISHABLE_KEY", async () => {
  await withEnv(
    {
      SUPABASE_URL: "https://x.supabase.co",
      SUPABASE_PUBLISHABLE_KEY: undefined,
    },
    () => {
      assertThrows(() => getSupabaseClient(), Error, "Missing required");
    },
  );
});

Deno.test({
  name: "getSupabaseClient - creates one client and reuses it",
  async fn() {
    await withEnv(
      {
        SUPABASE_URL: "https://x.supabase.co",
        SUPABASE_PUBLISHABLE_KEY: "key",
      },
      () => {
        const first = getSupabaseClient();
        assertEquals(getSupabaseClient(), first);
      },
    );
  },
  // The Supabase auth client may start background work it never stops
  sanitizeOps: false,
  sanitizeResources: false,
});
