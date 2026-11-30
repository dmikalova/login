// Unit tests for the crawler policy endpoint

import { assertEquals, assertStringIncludes } from "@std/assert";
import { app } from "../../src/app.ts";

Deno.test("GET /robots.txt - serves the no-crawl policy on any host", async () => {
  const res = await app.request("/robots.txt", {
    headers: { Host: "unknown.example" },
  });
  assertEquals(res.status, 200);
  assertStringIncludes(res.headers.get("Content-Type") ?? "", "text/plain");
  const body = await res.text();
  assertStringIncludes(body, "User-agent: *");
  assertStringIncludes(body, "Disallow: /");
});
