#!/usr/bin/env node
// A small local stand-in for Netlify's routing, so the app can be opened and
// tested on this machine. It is not Netlify and does not emulate its CDN,
// TLS or rate limiting.
//
//   node scripts/local-server.mjs [--port 8787] [--mode emulator|memory]
//
// Two modes:
//   emulator  runs the real files in netlify/functions with the real
//             @netlify/blobs client, talking to the BlobsServer that ships in
//             that package (the local store Netlify's own dev tools use).
//   memory    runs the same handlers on the in-memory store in
//             src/server/memory-blobs.js.
//
// Static files are served from public/ with the headers in public/_headers,
// read by this project's own parser.

import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { handleCreate, handleReveal } from "../src/server/handlers.js";
import { MemoryBlobs } from "../src/server/memory-blobs.js";
import { createSecretStore } from "../src/server/store.js";
import { headersForPath, parseHeadersFile } from "./lib/headers-file.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PUBLIC_DIR = path.join(ROOT, "public");

const CONTENT_TYPES = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".txt": "text/plain; charset=utf-8",
};

async function emulatorRoutes() {
  const { BlobsServer } = await import("@netlify/blobs/server");
  const { setEnvironmentContext } = await import("@netlify/blobs");
  await mkdir(path.join(ROOT, ".tmp"), { recursive: true });
  const directory = await mkdtemp(path.join(ROOT, ".tmp", "blobs-"));
  const token = "local-emulator-token";
  const blobsServer = new BlobsServer({ directory, token, logger: () => {} });
  const { address } = await blobsServer.start();
  // The same mechanism Netlify uses to tell a function where its store is.
  setEnvironmentContext({ edgeURL: address, uncachedEdgeURL: address, siteID: "local-site", token });
  const routes = new Map();
  for (const name of ["create", "reveal"]) {
    const module = await import(pathToFileURL(path.join(ROOT, "netlify", "functions", `${name}.mjs`)).href);
    routes.set(module.config.path, { method: module.config.method, handler: module.default });
  }
  return {
    routes,
    async stop() {
      await blobsServer.stop();
      await rm(directory, { recursive: true, force: true });
    },
  };
}

function memoryRoutes(log) {
  const store = createSecretStore(new MemoryBlobs());
  const options = { store, ...(log ? { log } : {}) };
  return {
    routes: new Map([
      ["/api/secrets", { method: "POST", handler: (request) => handleCreate(request, options) }],
      ["/api/secrets/reveal", { method: "POST", handler: (request) => handleReveal(request, options) }],
    ]),
    async stop() {},
  };
}

async function readBody(incoming) {
  const chunks = [];
  for await (const chunk of incoming) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function toRequest(incoming, body, origin) {
  const hasBody = incoming.method !== "GET" && incoming.method !== "HEAD";
  return new Request(new URL(incoming.url, origin), {
    method: incoming.method,
    headers: incoming.headers,
    body: hasBody ? body : undefined,
  });
}

async function staticResponse(pathname, headerRules) {
  let relative = decodeURIComponent(pathname);
  if (relative.endsWith("/")) {
    relative += "index.html";
  }
  const filePath = path.join(PUBLIC_DIR, relative);
  const insidePublic = filePath.startsWith(PUBLIC_DIR + path.sep);
  const servable = insidePublic && path.basename(filePath) !== "_headers";
  let status = 200;
  let body;
  let type = CONTENT_TYPES[path.extname(filePath)] ?? "application/octet-stream";
  try {
    if (!servable) {
      throw new Error("not servable");
    }
    body = await readFile(filePath);
  } catch {
    status = 404;
    body = await readFile(path.join(PUBLIC_DIR, "404.html"));
    type = CONTENT_TYPES[".html"];
  }
  const headers = Object.fromEntries(headersForPath(headerRules, pathname));
  return new Response(body, { status, headers: { ...headers, "content-type": type } });
}

/**
 * Start the server. `port: 0` picks a free port. `onRequest`, if given, is
 * called with everything the server received for each request, which lets a
 * test prove what a browser did and did not send.
 * @returns {Promise<{url: string, port: number, close: () => Promise<void>}>}
 */
export async function startLocalServer({ port = 0, mode = "emulator", log, onRequest } = {}) {
  const headerRules = parseHeadersFile(await readFile(path.join(PUBLIC_DIR, "_headers"), "utf8"));
  const api = mode === "memory" ? memoryRoutes(log) : await emulatorRoutes();
  let origin = "";

  const server = createServer(async (incoming, outgoing) => {
    let response;
    try {
      const body = await readBody(incoming);
      onRequest?.({ method: incoming.method, url: incoming.url, headers: { ...incoming.headers }, body: body.toString("utf8") });
      const { pathname } = new URL(incoming.url, origin);
      const route = api.routes.get(pathname);
      if (route && incoming.method === route.method) {
        response = await route.handler(toRequest(incoming, body, origin));
      } else if (incoming.method === "GET" || incoming.method === "HEAD") {
        response = await staticResponse(pathname, headerRules);
      } else {
        response = new Response(null, { status: 405 });
      }
    } catch {
      response = new Response(null, { status: 500 });
    }
    outgoing.writeHead(response.status, Object.fromEntries(response.headers));
    outgoing.end(incoming.method === "HEAD" ? undefined : Buffer.from(await response.arrayBuffer()));
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  origin = `http://127.0.0.1:${server.address().port}`;
  return {
    url: origin,
    port: server.address().port,
    async close() {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
      await api.stop();
    },
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const option = (name, fallback) => (args.includes(name) ? args[args.indexOf(name) + 1] : fallback);
  const server = await startLocalServer({
    port: Number(option("--port", "8787")),
    mode: option("--mode", "emulator"),
  });
  console.log(`Local stand-in (not Netlify) at ${server.url}  pid ${process.pid}  Ctrl+C to stop`);
  const shutdown = async () => {
    await server.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
