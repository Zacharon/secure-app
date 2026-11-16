// Runs the real pages in jsdom for tests: the real HTML files, the real page
// modules, the real crypto module and the real API handlers, joined by a fetch
// function that calls the handlers in-process and records every request.
//
// What this is not: a browser. jsdom does not load <script type="module">,
// does not enforce Content-Security-Policy and does not have its own Web
// Crypto, so the page modules are imported by Node and given jsdom's document.

import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { JSDOM } from "jsdom";

import { initCreatePage } from "../../public/js/create-page.js";
import { initRevealPage } from "../../public/js/reveal-page.js";
import { handleCreate, handleReveal } from "../../src/server/handlers.js";
import { createLogger } from "../../src/server/log.js";
import { MemoryBlobs } from "../../src/server/memory-blobs.js";
import { createSecretStore } from "../../src/server/store.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
export const TEST_ORIGIN = "https://burn-note.test";

/** A fake backend: the real handlers on an in-memory store, plus a request log. */
export function createBackend({ now = Date.now, storeFactory = createSecretStore } = {}) {
  const blobs = new MemoryBlobs();
  const store = storeFactory(blobs);
  const requests = [];
  const logLines = [];
  const log = createLogger((line) => logLines.push(line));
  const options = { store, now, log };
  async function fetchImpl(input, init = {}) {
    const url = new URL(input, TEST_ORIGIN);
    requests.push({ url: url.href, method: init.method ?? "GET", headers: { ...init.headers }, body: init.body ?? "" });
    const request = new Request(url, { method: init.method, headers: init.headers, body: init.body });
    if (url.pathname === "/api/secrets") {
      return handleCreate(request, options);
    }
    if (url.pathname === "/api/secrets/reveal") {
      return handleReveal(request, options);
    }
    return new Response(null, { status: 404 });
  }
  return { blobs, store, requests, logLines, fetchImpl };
}

async function loadPage(file, url) {
  const html = await readFile(path.join(ROOT, "public", file), "utf8");
  // runScripts lets inserted <script> elements execute, which is what the
  // inert-HTML test needs in order to mean anything.
  const dom = new JSDOM(html, { url, runScripts: "dangerously" });
  const clipboard = { text: null, writeText: async (text) => void (clipboard.text = text) };
  return { dom, window: dom.window, document: dom.window.document, clipboard };
}

export async function openCreatePage(backend) {
  const page = await loadPage("index.html", `${TEST_ORIGIN}/`);
  initCreatePage({
    document: page.document,
    location: page.window.location,
    fetchImpl: backend.fetchImpl,
    clipboard: page.clipboard,
  });
  return page;
}

export async function openRevealPage(backend, fragment) {
  const page = await loadPage("s/index.html", `${TEST_ORIGIN}/s/${fragment}`);
  initRevealPage({
    document: page.document,
    location: page.window.location,
    history: page.window.history,
    fetchImpl: backend.fetchImpl,
    clipboard: page.clipboard,
  });
  return page;
}

/** Wait until `condition()` is true. The page handlers are async. */
export async function waitFor(condition, description = "condition") {
  for (let attempt = 0; attempt < 400; attempt += 1) {
    if (condition()) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  throw new Error(`Timed out waiting for ${description}`);
}

/** Type a secret into the create page and submit. Returns the link. */
export async function submitSecret(page, plaintext, ttl = "3600") {
  const { document, window } = page;
  document.getElementById("secret-input").value = plaintext;
  document.getElementById("ttl-select").value = ttl;
  document.getElementById("create-form").dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));
  const status = document.getElementById("create-status");
  await waitFor(() => !document.getElementById("result").hidden || status.textContent !== "", "create to finish");
  return document.getElementById("link-output").value;
}

/** Press Reveal and wait for the page to settle. */
export async function pressReveal(page) {
  const { document } = page;
  document.getElementById("reveal-button").click();
  const status = document.getElementById("reveal-status");
  await waitFor(() => !document.getElementById("result").hidden || status.textContent !== "", "reveal to finish");
}
