// Hono application setup
import { Hono } from "hono";
import { serveStatic } from "hono/deno";
import { domainMiddleware } from "./middleware.ts";
import { routes } from "./routes.ts";

export const app = new Hono();

// Health check endpoint (no domain validation required)
app.get("/health", (c) => c.text("OK"));

// Crawler policy: no crawler access (no domain validation required)
app.get("/robots.txt", serveStatic({ path: "./src/public/robots.txt" }));

// Apply domain middleware to all other routes
app.use("*", domainMiddleware);

// Mount routes
app.route("/", routes);
