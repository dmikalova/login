// Unit tests for session cookie helpers

import { assertEquals } from "@std/assert";
import { Hono } from "hono";
import {
  clearSessionCookie,
  getSessionCookie,
  setSessionCookie,
} from "../../src/cookie.ts";

// A bare app with no domain middleware, so requests may omit the Host header.
const app = new Hono();
app.get("/set", (c) => {
  setSessionCookie(c, "jwt");
  return c.text("ok");
});
app.get("/clear", (c) => {
  clearSessionCookie(c);
  return c.text("ok");
});
app.get("/read", (c) => c.text(String(getSessionCookie(c))));

Deno.test("setSessionCookie - without a Host header uses a bare dot domain", async () => {
  const res = await app.request("/set");
  assertEquals(
    res.headers.get("Set-Cookie"),
    "session=jwt; Domain=.; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Lax",
  );
});

Deno.test("clearSessionCookie - without a Host header uses a bare dot domain", async () => {
  const res = await app.request("/clear");
  assertEquals(
    res.headers.get("Set-Cookie"),
    "session=; Domain=.; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
  );
});

Deno.test("getSessionCookie - reads the session among other cookies", async () => {
  const res = await app.request("/read", {
    headers: { Cookie: "a=1; session=abc; b=2" },
  });
  assertEquals(await res.text(), "abc");
});

Deno.test("getSessionCookie - returns null without a session cookie", async () => {
  let res = await app.request("/read", { headers: { Cookie: "a=1" } });
  assertEquals(await res.text(), "null");
  res = await app.request("/read");
  assertEquals(await res.text(), "null");
});
