// The real pages, driven in jsdom. See scripts/lib/page-harness.mjs for what
// jsdom does and does not stand in for.

import assert from "node:assert/strict";
import { test } from "node:test";

import { parseFragment } from "../public/js/crypto.js";
import { LIMITS } from "../public/js/limits.js";
import { renderSecret } from "../public/js/reveal-page.js";
import {
  TEST_ORIGIN,
  createBackend,
  openCreatePage,
  openRevealPage,
  pressReveal,
  submitSecret,
  waitFor,
} from "../scripts/lib/page-harness.mjs";
import { OWNER_SWITCH_KEY } from "../src/server/store.js";
import { renderSecretUnsafely, renderSecretWithInnerHtml } from "./fixtures/unsafe-render.js";

const HOSTILE = '<script>window.__secretRan = "yes";</script><img src="x" onerror="window.__secretRan = \'yes\'"><b>bold</b>';

test("create page: a secret becomes a link whose key is only in the fragment", async () => {
  const backend = createBackend();
  const page = await openCreatePage(backend);
  const link = await submitSecret(page, "correct horse battery staple", "86400");

  const url = new URL(link);
  assert.equal(url.origin, TEST_ORIGIN);
  assert.equal(url.pathname, "/s/");
  assert.equal(url.search, "");
  const { id, key } = parseFragment(url.hash);

  assert.equal(backend.requests.length, 1);
  const [request] = backend.requests;
  assert.equal(request.method, "POST");
  assert.equal(request.url, `${TEST_ORIGIN}/api/secrets`);
  const sent = JSON.parse(request.body);
  assert.deepEqual(Object.keys(sent).sort(), ["ciphertext", "iv", "ttl", "v", "verifierHash"]);
  assert.equal(sent.ttl, 86400);
  assert.equal(sent.ciphertext.length, LIMITS.ciphertextChars);
  const everythingSent = JSON.stringify(request);
  assert.equal(everythingSent.includes(key), false);
  assert.equal(everythingSent.includes("correct horse"), false);
  assert.deepEqual(backend.blobs.keys(), [`s/${id}`]);

  assert.equal(page.document.getElementById("create-form").hidden, true);
  assert.equal(page.document.getElementById("secret-input").value, "");
  assert.match(page.document.getElementById("expiry-note").textContent, /deleted on .* GMT/);
  page.document.getElementById("copy-button").click();
  await waitFor(() => page.clipboard.text !== null, "copy");
  assert.equal(page.clipboard.text, link);
});

test("create page: empty and oversized secrets are refused before any request", async () => {
  const backend = createBackend();
  const page = await openCreatePage(backend);
  await submitSecret(page, "");
  assert.match(page.document.getElementById("create-status").textContent, /Type a secret/);
  await submitSecret(page, "x".repeat(LIMITS.maxPlaintextBytes + 1));
  assert.match(page.document.getElementById("create-status").textContent, /too long/);
  assert.equal(backend.requests.length, 0);
  assert.equal(page.document.getElementById("result").hidden, true);
});

test("create page: the byte counter counts UTF-8 bytes", async () => {
  const page = await openCreatePage(createBackend());
  const input = page.document.getElementById("secret-input");
  input.value = "é🔐";
  input.dispatchEvent(new page.window.Event("input", { bubbles: true }));
  assert.equal(page.document.getElementById("byte-counter").textContent, `6 / ${LIMITS.maxPlaintextBytes} bytes`);
});

test("create page: a closed intake is reported and nothing is shown as a link", async () => {
  const backend = createBackend();
  await backend.blobs.set(OWNER_SWITCH_KEY, "closed");
  const page = await openCreatePage(backend);
  const link = await submitSecret(page, "will not be stored");
  assert.equal(link, "");
  assert.match(page.document.getElementById("create-status").textContent, /not being accepted/);
});

test("reveal page: loading requests nothing; pressing Reveal shows the secret once", async () => {
  const backend = createBackend();
  const link = await submitSecret(await openCreatePage(backend), "one time only");
  const before = backend.requests.length;

  const page = await openRevealPage(backend, new URL(link).hash);
  assert.equal(backend.requests.length, before);
  assert.equal(page.document.getElementById("result").hidden, true);

  await pressReveal(page);
  assert.equal(backend.requests.length, before + 1);
  const reveal = backend.requests.at(-1);
  assert.equal(reveal.method, "POST");
  assert.deepEqual(Object.keys(JSON.parse(reveal.body)), ["id", "verifier"]);
  assert.equal(page.document.getElementById("secret-output").textContent, "one time only");
  // The key is dropped from the address bar once the link has been used.
  assert.equal(page.window.location.hash, "");

  const secondVisit = await openRevealPage(backend, new URL(link).hash);
  await pressReveal(secondVisit);
  assert.equal(secondVisit.document.getElementById("result").hidden, true);
  assert.match(secondVisit.document.getElementById("reveal-status").textContent, /already opened/);
});

test("reveal page: a truncated link is refused without a request, so it cannot burn the secret", async () => {
  const backend = createBackend();
  const link = await submitSecret(await openCreatePage(backend), "still unread");
  const fragment = new URL(link).hash;
  const before = backend.requests.length;
  for (const broken of ["", "#", fragment.slice(0, -5), `${fragment}extra`]) {
    const page = await openRevealPage(backend, broken);
    assert.equal(page.document.getElementById("reveal-prompt").hidden, true);
    assert.match(page.document.getElementById("reveal-status").textContent, /incomplete/);
  }
  assert.equal(backend.requests.length, before);
  const page = await openRevealPage(backend, fragment);
  await pressReveal(page);
  assert.equal(page.document.getElementById("secret-output").textContent, "still unread");
});

test("reveal page: a mistyped key is refused by the server and does not burn the secret", async () => {
  const backend = createBackend();
  const link = await submitSecret(await openCreatePage(backend), "needs the right key");
  const { id, key } = parseFragment(new URL(link).hash);
  // One character wrong, near each end: the link still has the right shape,
  // so only the verifier can catch it. (The very last of the 43 characters
  // carries two padding bits, so some changes to it decode to the same key.
  // The second-to-last carries six real bits.)
  const swap = (char) => (char === "A" ? "B" : "A");
  for (const wrongKey of [swap(key[0]) + key.slice(1), key.slice(0, -2) + swap(key.at(-2)) + key.at(-1)]) {
    const page = await openRevealPage(backend, `#${id}.${wrongKey}`);
    await pressReveal(page);
    assert.equal(page.document.getElementById("result").hidden, true);
    assert.equal(page.document.getElementById("secret-output").textContent, "");
    assert.match(page.document.getElementById("reveal-status").textContent, /not available/);
  }
  assert.deepEqual(backend.blobs.keys(), [`s/${id}`], "still stored and unclaimed");
  const right = await openRevealPage(backend, new URL(link).hash);
  await pressReveal(right);
  assert.equal(right.document.getElementById("secret-output").textContent, "needs the right key");
});

test("a secret containing <script> is rendered inert", async () => {
  const backend = createBackend();
  const link = await submitSecret(await openCreatePage(backend), HOSTILE);
  const page = await openRevealPage(backend, new URL(link).hash);
  await pressReveal(page);
  const output = page.document.getElementById("secret-output");
  assert.equal(output.textContent, HOSTILE);
  assert.equal(output.children.length, 0);
  assert.equal(page.document.querySelectorAll("#secret-output script, #secret-output img, #secret-output b").length, 0);
  assert.equal(page.window.__secretRan, undefined);
  // The create page also never parsed it.
  assert.equal(page.document.scripts.length, 1);
});

test("negative control: the same secret runs when a fixture renderer parses it as HTML", async () => {
  const parsed = await openRevealPage(createBackend(), "");
  renderSecretUnsafely(parsed.document.getElementById("secret-output"), HOSTILE);
  assert.equal(parsed.window.__secretRan, "yes");
  assert.ok(parsed.document.getElementById("secret-output").children.length > 0);

  // innerHTML does not run <script>, but it still builds live elements.
  const viaInnerHtml = await openRevealPage(createBackend(), "");
  renderSecretWithInnerHtml(viaInnerHtml.document.getElementById("secret-output"), HOSTILE);
  assert.ok(viaInnerHtml.document.querySelector("#secret-output img[onerror]"));

  const safe = await openRevealPage(createBackend(), "");
  renderSecret(safe.document.getElementById("secret-output"), HOSTILE);
  assert.equal(safe.window.__secretRan, undefined);
  assert.equal(safe.document.getElementById("secret-output").children.length, 0);
});

test("status messages are written as text too", async () => {
  // Nothing the server says is parsed as HTML either: an unknown error code
  // falls back to a fixed message.
  const backend = createBackend();
  const hostileFetch = async () =>
    new Response(JSON.stringify({ error: "<img src=x onerror=alert(1)>" }), { status: 400, headers: { "content-type": "application/json" } });
  const page = await openCreatePage({ ...backend, fetchImpl: hostileFetch });
  await submitSecret(page, "anything");
  const status = page.document.getElementById("create-status");
  assert.equal(status.children.length, 0);
  assert.match(status.textContent, /refused the request/);
});
