// Serves the built console (apps/console/dist) from the service, so the console, API and session cookie share one
// origin in a single-container deployment. Enabled only when KILN_CONSOLE_DIR is set. Read-only: GET/HEAD only.
import { existsSync, readFileSync, statSync } from "node:fs";
import { extname, resolve, sep } from "node:path";
import type { FastifyReply, FastifyRequest } from "fastify";

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".webmanifest": "application/manifest+json",
  ".woff2": "font/woff2",
};

/** Paths owned by the API; never answered with the console. */
const API_PREFIXES = ["/api/", "/v1/", "/healthz"];

export function consoleHandler(dir: string) {
  const root = resolve(dir);
  const index = resolve(root, "index.html");
  if (!existsSync(index)) throw new Error(`KILN_CONSOLE_DIR has no index.html: ${root}`);

  /** Returns true when it answered the request. */
  return function serve(req: FastifyRequest, reply: FastifyReply): boolean {
    if (req.method !== "GET" && req.method !== "HEAD") return false;
    const path = req.url.split("?")[0] ?? "/";
    if (API_PREFIXES.some((p) => path === p.replace(/\/$/, "") || path.startsWith(p))) return false;
    let rel: string;
    try {
      rel = decodeURIComponent(path);
    } catch {
      return false;
    }
    if (rel.includes("\0")) return false;
    const target = resolve(root, "." + rel);
    // Path traversal guard: the resolved file must stay inside the console directory.
    const inside = target === root || target.startsWith(root + sep);
    let file = index;
    if (inside && existsSync(target) && statSync(target).isFile()) file = target;
    else if (extname(rel) && extname(rel) !== ".html") return false; // a missing asset is a 404, not the app shell
    const body = readFileSync(file);
    reply.header("content-type", TYPES[extname(file)] ?? "application/octet-stream");
    // Vite fingerprints everything under /assets/, so those can be cached; the shell must always be fresh.
    reply.header(
      "cache-control",
      file.startsWith(resolve(root, "assets") + sep) ? "public, max-age=31536000, immutable" : "no-cache",
    );
    reply.status(200).send(req.method === "HEAD" ? undefined : body);
    return true;
  };
}
