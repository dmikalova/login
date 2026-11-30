// Route tests for login, callback, logout, error and domain validation.
//
// The JWKS key is cached in the handlers module, so the tests that need no
// key run before the tests that fetch one. Keep this order.

import { assertEquals, assertStringIncludes } from "@std/assert";
import { create } from "djwt";
import { app } from "../../src/app.ts";
import { quietly, withEnv, withFetch } from "./env.ts";

const HOST = { Host: "login.mklv.tech" };
const SUPABASE_URL = "https://project.supabase.co/";
const JWKS_URL = "https://project.supabase.co/auth/v1/.well-known/jwks.json";
const CONFIG = {
  GOOGLE_CLIENT_ID: "google-client",
  SUPABASE_URL,
  SUPABASE_PUBLISHABLE_KEY: "publishable",
  DATABASE_URL_TRANSACTION: undefined,
};

function now(): number {
  return Math.floor(Date.now() / 1000);
}

// An unsigned token with the given payload, as decodeJwtPayload reads it.
function unsignedToken(payload: Record<string, unknown>): string {
  const body = btoa(JSON.stringify(payload)).replace(/=+$/, "");
  return `e30.${body}.sig`;
}

function get(path: string, headers: Record<string, string> = HOST) {
  return app.request(path, { headers });
}

function withSession(token: string) {
  return { ...HOST, Cookie: `theme=dark; session=${token}` };
}

// ---- Domain middleware --------------------------------------------------

Deno.test("middleware - rejects an unsupported host", async () => {
  const res = await get("/", { Host: "evil.example" });
  assertEquals(res.status, 400);
  assertEquals(await res.text(), "Unsupported domain: evil.example");
});

Deno.test("middleware - rejects a request without a Host header", async () => {
  const res = await get("/", {});
  assertEquals(res.status, 400);
  assertEquals(await res.text(), "Unsupported domain: unknown");
});

// ---- Login page ---------------------------------------------------------

Deno.test("login - renders the page with config, error and return URL", async () => {
  await withEnv(CONFIG, async () => {
    const res = await get(
      "/?returnUrl=https://tasks.mklv.tech/x&error=%3Cb%3Ebad",
      { ...HOST, Cookie: "theme=dark" },
    );
    assertEquals(res.status, 200);
    const html = await res.text();
    assertStringIncludes(html, 'domain: "mklv.tech"');
    assertStringIncludes(html, 'error: "&lt;b&gt;bad"');
    assertStringIncludes(html, 'returnUrl: "https://tasks.mklv.tech/x"');
    assertStringIncludes(html, 'googleClientId: "google-client"');
    assertStringIncludes(html, 'supabaseKey: "publishable"');
  });
});

Deno.test("login - drops a return URL outside the domain family", async () => {
  await withEnv(CONFIG, async () => {
    const res = await get("/?returnUrl=https://evil.example/");
    const html = await res.text();
    assertStringIncludes(html, 'returnUrl: "" || null');
    assertStringIncludes(html, 'error: "" || null');
  });
});

Deno.test("login - fails without GOOGLE_CLIENT_ID", async () => {
  await withEnv({ ...CONFIG, GOOGLE_CLIENT_ID: undefined }, async () => {
    const res = await get("/");
    assertEquals(res.status, 500);
    assertEquals(await res.text(), "Server configuration error");
  });
});

Deno.test("login - fails without SUPABASE_PUBLISHABLE_KEY", async () => {
  await withEnv(
    { ...CONFIG, SUPABASE_PUBLISHABLE_KEY: undefined },
    async () => {
      const res = await get("/");
      assertEquals(res.status, 500);
    },
  );
});

// Without a JWKS key, the session is checked by expiration only.
Deno.test("login - without SUPABASE_URL a session is invalid and cleared", async () => {
  await withEnv({ ...CONFIG, SUPABASE_URL: undefined }, async () => {
    const token = unsignedToken({ exp: now() + 600 });
    // getSupabaseUrl throws again when the page renders, so Hono answers 500
    const res = await quietly(async () => await get("/", withSession(token)));
    assertEquals(res.status, 500);
  });
});

Deno.test("login - JWKS fetch failure falls back to the expiration check", async () => {
  await withEnv(CONFIG, async () => {
    await withFetch(() => new Response("down", { status: 503 }), async () => {
      await quietly(async () => {
        // A session that has not expired redirects to the return URL
        const valid = unsignedToken({ exp: now() + 600 });
        let res = await get(
          "/?returnUrl=/dashboard",
          withSession(valid),
        );
        assertEquals(res.status, 302);
        assertEquals(res.headers.get("Location"), "/dashboard");

        // An expired session is cleared and the page renders
        const expired = unsignedToken({ exp: now() - 600 });
        res = await get("/", withSession(expired));
        assertEquals(res.status, 200);
        assertStringIncludes(
          res.headers.get("Set-Cookie") ?? "",
          "session=; Domain=.mklv.tech; Path=/; Max-Age=0",
        );

        // A session without an expiration is invalid
        res = await get("/", withSession(unsignedToken({ sub: "u" })));
        assertEquals(res.status, 200);

        // A token that does not decode is invalid
        res = await get("/", withSession("not-a-jwt"));
        assertEquals(res.status, 200);
      });
    });
  });
});

Deno.test("login - JWKS without keys, without ES256, or unreachable is ignored", async () => {
  const responses = [
    () => Response.json({}),
    () => Response.json({ keys: [] }),
    () => Response.json({ keys: [{ alg: "RS256" }] }),
    () => {
      throw new Error("offline");
    },
  ];
  await withEnv(CONFIG, async () => {
    for (const respond of responses) {
      await withFetch(respond, async () => {
        await quietly(async () => {
          const valid = unsignedToken({ exp: now() + 600 });
          const res = await get("/", withSession(valid));
          // The fallback accepts the unexpired session: redirect to the root
          assertEquals(res.status, 302);
          assertEquals(res.headers.get("Location"), "https://mklv.tech/");
        });
      });
    }
  });
});

// ---- Signed sessions ----------------------------------------------------

async function keyPair() {
  return await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
}

Deno.test("login - verifies signed sessions with the JWKS key", async () => {
  const signing = await keyPair();
  const other = await keyPair();
  const jwk = {
    ...(await crypto.subtle.exportKey("jwk", signing.publicKey)),
    alg: "ES256",
    kid: "k1",
  };
  let fetches = 0;

  await withEnv(CONFIG, async () => {
    await withFetch((url) => {
      assertEquals(url, JWKS_URL);
      fetches++;
      return Response.json({ keys: [{ alg: "RS256" }, jwk] });
    }, async () => {
      await quietly(async () => {
        const header = { alg: "ES256", typ: "JWT" } as const;

        // A valid signature with an unexpired token redirects
        const valid = await create(
          header,
          { exp: now() + 600 },
          signing.privateKey,
        );
        let res = await get(
          "/?returnUrl=https://evil.example/",
          withSession(valid),
        );
        assertEquals(res.status, 302);
        assertEquals(res.headers.get("Location"), "https://mklv.tech/");

        // The key is cached: a second check does not fetch again
        res = await get("/", withSession(valid));
        assertEquals(res.status, 302);
        assertEquals(fetches, 1);

        // Expired past the one minute tolerance
        const expired = await create(
          header,
          { exp: now() - 120 },
          signing.privateKey,
        );
        res = await get("/", withSession(expired));
        assertEquals(res.status, 200);

        // No expiration claim
        const noExp = await create(header, { sub: "u" }, signing.privateKey);
        res = await get("/", withSession(noExp));
        assertEquals(res.status, 200);

        // Signed by another key
        const forged = await create(
          header,
          { exp: now() + 600 },
          other.privateKey,
        );
        res = await get("/", withSession(forged));
        assertEquals(res.status, 200);

        // After an hour the cached key is fetched again
        const realNow = Date.now;
        Date.now = () => realNow() + 2 * 3600 * 1000;
        try {
          const later = await create(
            header,
            { exp: now() + 600 },
            signing.privateKey,
          );
          res = await get("/", withSession(later));
          assertEquals(res.status, 302);
          assertEquals(fetches, 2);
        } finally {
          Date.now = realNow;
        }
      });
    });
  });
});

// ---- Callback -----------------------------------------------------------

Deno.test("callback - without a token renders the client-side page", async () => {
  await withEnv(CONFIG, async () => {
    const html = await (await get("/callback")).text();
    assertStringIncludes(
      html,
      'const supabaseUrl = "https://project.supabase.co/"',
    );
    assertStringIncludes(html, 'const supabaseKey = "publishable"');
  });
  await withEnv(
    { ...CONFIG, SUPABASE_PUBLISHABLE_KEY: undefined },
    async () => {
      const html = await (await get("/callback")).text();
      assertStringIncludes(html, 'const supabaseKey = ""');
    },
  );
});

Deno.test("callback - sets the session cookie and redirects", async () => {
  await withEnv(CONFIG, async () => {
    await quietly(async () => {
      // A token with a subject records the login; the failed write is logged
      const token = unsignedToken({ sub: "user-1", exp: now() + 600 });
      let res = await get(
        `/callback?token=${token}&returnUrl=/home`,
        { Host: "login.keyforge.cards" },
      );
      assertEquals(res.status, 302);
      assertEquals(res.headers.get("Location"), "/home");
      assertStringIncludes(
        res.headers.get("Set-Cookie") ?? "",
        `session=${token}; Domain=.keyforge.cards; Path=/; Max-Age=604800`,
      );
      // Let the background login record fail and log
      await new Promise((resolve) => setTimeout(resolve, 0));

      // A token without a subject skips the record
      const anon = unsignedToken({ exp: now() + 600 });
      res = await get(`/callback?token=${anon}`);
      assertEquals(res.headers.get("Location"), "https://mklv.tech/");
    });
  });
});

// ---- Logout -------------------------------------------------------------

Deno.test("logout - clears the session and redirects", async () => {
  let res = await get("/logout?returnUrl=https://tasks.mklv.tech/");
  assertEquals(res.status, 302);
  assertEquals(res.headers.get("Location"), "https://tasks.mklv.tech/");
  assertStringIncludes(res.headers.get("Set-Cookie") ?? "", "Max-Age=0");

  res = await get("/logout");
  assertEquals(res.headers.get("Location"), "https://mklv.tech/");
});

// ---- Error page ---------------------------------------------------------

Deno.test("error - shows the message for a known code", async () => {
  const html = await (await get(
    "/error?code=access_denied&returnUrl=/back",
  )).text();
  assertStringIncludes(html, "Access Denied");
  assertStringIncludes(html, 'href="/?returnUrl=%2Fback"');
});

Deno.test("error - falls back to the default message", async () => {
  for (const path of ["/error?code=unknown", "/error"]) {
    const html = await (await get(path)).text();
    assertStringIncludes(html, "Sign In Error");
    assertStringIncludes(html, 'href="/"');
  }
  const html = await (await get(
    "/error?returnUrl=https://evil.example/",
  )).text();
  assertStringIncludes(html, 'href="/"');
});
