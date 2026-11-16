// The security checks behind the README's claims.
//
// Each check makes two observations and passes only if both hold:
//   blocked   the bad case is refused
//   control   the opposite case behaves differently: a valid request is
//             accepted, or a deliberately broken fixture is caught
// A check that could not fail would prove nothing, so every check has both.
//
// Everything here runs in-process against the real handlers, the real page
// code and the real config files. Nothing here touches Netlify. What only a
// deployed site can show is listed in the README under "Not verified".
//
// Used by demo.mjs (writes reports/security-checks.*) and by the test suite.

import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  DecryptError,
  SecretTooLargeError,
  decryptSecret,
  encryptSecret,
  parseFragment,
  redemptionProof,
  toBase64Url,
} from "../public/js/crypto.js";
import { ID_PATTERN, LIMITS } from "../public/js/limits.js";
import { renderSecret } from "../public/js/reveal-page.js";
import { handleCreate, handleReveal, handleSweep } from "../src/server/handlers.js";
import { newId } from "../src/server/ids.js";
import { createLogger } from "../src/server/log.js";
import { MemoryBlobs } from "../src/server/memory-blobs.js";
import {
  BRAKE_KEY,
  CLAIM_GRACE_SECONDS,
  OWNER_SWITCH_KEY,
  STORE_NAME,
  createSecretStore,
  storeNameForContext,
} from "../src/server/store.js";
import {
  createNoRecheckStore,
  createNoVerifierStore,
  createReadThenDeleteStore,
  createReplayStore,
} from "../test/fixtures/broken-stores.js";
import { renderSecretUnsafely } from "../test/fixtures/unsafe-render.js";
import { headersForPath, parseHeadersFile } from "./lib/headers-file.mjs";
import {
  TEST_ORIGIN,
  createBackend,
  openCreatePage,
  openRevealPage,
  pressReveal,
  submitSecret,
} from "./lib/page-harness.mjs";
import {
  checkApiFunctionConfig,
  checkHeaderPolicy,
  checkHtml,
  checkRuleset,
  checkSecurityTxt,
  checkServedOrigins,
  checkWorkflow,
} from "./lib/policy.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (relative) => readFile(path.join(ROOT, relative), "utf8");
const load = (relative) => import(pathToFileURL(path.join(ROOT, relative)).href);

// A fixed clock, so nothing in the report depends on when it was run.
const NOW = Date.UTC(2026, 0, 15, 12, 0, 0);
const HOUR = 3600 * 1000;

function apiRequest(pathname, body, { method = "POST", headers = {} } = {}) {
  const init = { method, headers: { "content-type": "application/json", ...headers } };
  if (method !== "GET" && method !== "HEAD") {
    init.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  return new Request(TEST_ORIGIN + pathname, init);
}

// Verifiers made by sealed(), by the hash the create request carries. The
// harness uses them to send a reveal the way the real page does.
const verifiers = new Map();

/** A well-formed verifier that matches nothing. */
const strayVerifier = () => toBase64Url(globalThis.crypto.getRandomValues(new Uint8Array(LIMITS.verifierBytes)));

/**
 * The real handlers on an in-memory store, with a clock that can be moved.
 * `reveal({ id })` adds the verifier the sender's browser would hold, as the
 * real page does. `revealRaw` sends the body exactly as given.
 */
function harness(storeFactory = createSecretStore, wrap = (blobs) => blobs) {
  const blobs = new MemoryBlobs();
  const verifierById = new Map();
  const calls = { get: 0, set: 0, delete: 0, list: 0 };
  const counted = {
    get: (...args) => ((calls.get += 1), blobs.get(...args)),
    set: (...args) => ((calls.set += 1), blobs.set(...args)),
    delete: (...args) => ((calls.delete += 1), blobs.delete(...args)),
    list: (...args) => ((calls.list += 1), blobs.list(...args)),
  };
  const withVerifier = (body) => {
    if (typeof body !== "object" || body === null || Array.isArray(body) || "verifier" in body || !("id" in body)) {
      return body;
    }
    return { ...body, verifier: verifierById.get(body.id) ?? strayVerifier() };
  };
  const logLines = [];
  const state = { now: NOW };
  const options = {
    store: storeFactory(wrap(counted)),
    now: () => state.now,
    log: createLogger((line) => logLines.push(line)),
  };
  return {
    blobs,
    calls,
    logLines,
    state,
    options,
    async create(body, extra) {
      const response = await handleCreate(apiRequest("/api/secrets", body, extra), options);
      if (response.status === 201 && verifiers.has(body?.verifierHash)) {
        verifierById.set((await response.clone().json()).id, verifiers.get(body.verifierHash));
      }
      return response;
    },
    reveal: (body, extra) => handleReveal(apiRequest("/api/secrets/reveal", withVerifier(body), extra), options),
    revealRaw: (body, extra) => handleReveal(apiRequest("/api/secrets/reveal", body, extra), options),
    sweep: (limits) => handleSweep({ ...options, limits }),
  };
}

async function sealed(plaintext = "synthetic secret", ttl = 3600) {
  const { ciphertext, iv, key } = await encryptSecret(plaintext);
  const { verifier, verifierHash } = await redemptionProof(key);
  verifiers.set(verifierHash, verifier);
  return { body: { v: LIMITS.version, ciphertext, iv, ttl, verifierHash }, key, verifier };
}

async function createOne(h, plaintext, ttl) {
  const { body, key, verifier } = await sealed(plaintext, ttl);
  const response = await h.create(body);
  const { id } = await response.json();
  return { id, key, verifier, status: response.status };
}

const statuses = (responses) => responses.map((response) => response.status).join(", ");

const CHECKS = [
  {
    id: "SC-01",
    phase: "Design",
    title: "A link works once",
    evidence: ["src/server/store.js", "test/handlers.test.js"],
    async run() {
      const h = harness();
      const { id } = await createOne(h);
      const first = await h.reveal({ id });
      const second = await h.reveal({ id });
      const broken = harness(createReplayStore);
      const { id: brokenId } = await createOne(broken);
      const replay = [await broken.reveal({ id: brokenId }), await broken.reveal({ id: brokenId })];
      return {
        blocked: {
          pass: first.status === 200 && second.status === 404 && !h.blobs.keys().some((key) => key.startsWith("s/")),
          detail: `Two reads of one id returned ${statuses([first, second])}, and the ciphertext was gone from the store.`,
        },
        control: {
          pass: replay[0].status === 200 && replay[1].status === 200,
          detail: `The same two reads against a fixture store that never deletes returned ${statuses(replay)}, so the test can tell the difference.`,
        },
      };
    },
  },
  {
    id: "SC-02",
    phase: "Design",
    title: "Simultaneous readers: one wins",
    evidence: ["src/server/store.js", "test/fixtures/broken-stores.js", "docs/threat-model.md"],
    async run() {
      const readers = 20;
      const race = async (storeFactory) => {
        const h = harness(storeFactory);
        const { id } = await createOne(h);
        const responses = await Promise.all(Array.from({ length: readers }, () => h.reveal({ id })));
        return responses.filter((response) => response.status === 200).length;
      };
      const winners = await race(createSecretStore);
      const brokenWinners = await race(createReadThenDeleteStore);
      return {
        blocked: {
          pass: winners === 1,
          detail: `${readers} reads of one id started together: ${winners} got the ciphertext. In-memory store only; see "Not verified" for the hosted store.`,
        },
        control: {
          pass: brokenWinners > 1,
          detail: `Against a fixture store that reads and then deletes with no claim, more than one of the ${readers} got it (${brokenWinners}).`,
        },
      };
    },
  },
  {
    id: "SC-03",
    phase: "Requirements",
    title: "Opening a link does not use it up",
    evidence: ["public/js/reveal-page.js", "netlify/functions/reveal.mjs", "test/pages.test.js"],
    async run() {
      const h = harness();
      const { id } = await createOne(h);
      const get = await h.reveal(null, { method: "GET" });
      const head = await h.reveal(null, { method: "HEAD" });
      const stillThere = h.blobs.keys().includes(`s/${id}`);

      const backend = createBackend();
      const link = await submitSecret(await openCreatePage(backend), "scanner check");
      const before = backend.requests.length;
      const page = await openRevealPage(backend, new URL(link).hash);
      const afterLoad = backend.requests.length - before;
      await pressReveal(page);
      const afterClick = backend.requests.length - before;
      return {
        blocked: {
          pass: get.status === 405 && head.status === 405 && stillThere && afterLoad === 0,
          detail: `GET and HEAD on the reveal endpoint returned ${statuses([get, head])} and left the secret stored. Loading the reveal page made ${afterLoad} requests.`,
        },
        control: {
          pass: afterClick === 1 && backend.requests.at(-1).method === "POST" && !page.document.getElementById("result").hidden,
          detail: `Pressing Reveal made ${afterClick} POST request and showed the secret.`,
        },
      };
    },
  },
  {
    id: "SC-04",
    phase: "Design",
    title: "Unread secrets expire",
    evidence: ["src/server/ids.js", "src/server/store.js", "netlify/functions/sweep.mjs"],
    async run() {
      const h = harness();
      const expired = await createOne(h, "expires", 3600);
      const live = await createOne(h, "still live", 86400);
      h.state.now = NOW + HOUR + 1000;
      const readsBefore = h.calls.get;
      const late = await h.reveal({ id: expired.id });
      const storeReads = h.calls.get - readsBefore;
      const farFuture = `${(Math.floor(NOW / 1000) + LIMITS.maxTtlSeconds * 2).toString(36)}.${expired.id.split(".")[1]}`;
      const forged = await h.reveal({ id: farFuture });
      const swept = await h.sweep();
      const expiredGone = !h.blobs.keys().includes(`s/${expired.id}`);
      const inTime = await h.reveal({ id: live.id });
      return {
        blocked: {
          pass: late.status === 404 && storeReads === 0 && forged.status === 404 && swept.deleted === 1 && expiredGone,
          detail: `A read one second after expiry returned ${late.status} with ${storeReads} store reads. An id claiming an expiry beyond the longest lifetime returned ${forged.status}. The sweep deleted ${swept.deleted} expired ciphertext.`,
        },
        control: {
          pass: inTime.status === 200 && swept.stored === 1,
          detail: `A secret with a longer lifetime, read at the same moment, returned ${inTime.status}.`,
        },
      };
    },
  },
  {
    id: "SC-05",
    phase: "Implementation",
    title: "Oversized input is refused",
    evidence: ["src/server/http.js", "public/js/crypto.js", "public/js/limits.js"],
    async run() {
      const h = harness();
      const { body } = await sealed();
      const huge = JSON.stringify({ ...body, ciphertext: "A".repeat(LIMITS.maxCreateBodyBytes) });
      const declared = await h.create(huge);
      // A streamed body carries no Content-Length, so only byte counting can stop it.
      const stream = new Blob([huge]).stream();
      const streamed = await handleCreate(
        new Request(`${TEST_ORIGIN}/api/secrets`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: stream,
          duplex: "half",
        }),
        h.options,
      );
      let clientRefused = false;
      try {
        await encryptSecret("x".repeat(LIMITS.maxPlaintextBytes + 1));
      } catch (error) {
        clientRefused = error instanceof SecretTooLargeError;
      }
      const stored = h.blobs.keys().length;
      const largest = await h.create((await sealed("x".repeat(LIMITS.maxPlaintextBytes))).body);
      return {
        blocked: {
          pass: declared.status === 413 && streamed.status === 413 && clientRefused && stored === 0,
          detail: `A request body over ${LIMITS.maxCreateBodyBytes} bytes returned ${declared.status} with a Content-Length and ${streamed.status} when streamed without one. The browser code refused a ${LIMITS.maxPlaintextBytes + 1}-byte secret. Nothing was stored.`,
        },
        control: {
          pass: largest.status === 201,
          detail: `A secret of exactly ${LIMITS.maxPlaintextBytes} bytes was accepted (${largest.status}).`,
        },
      };
    },
  },
  {
    id: "SC-06",
    phase: "Implementation",
    title: "Only one request shape is accepted",
    evidence: ["src/server/validate.js", "test/validate.test.js"],
    async run() {
      const h = harness();
      const { body } = await sealed();
      const bad = {
        "not JSON": "{not json",
        "an array": [],
        "extra field": { ...body, filename: "payload.bin" },
        "missing field": { v: body.v, ciphertext: body.ciphertext, iv: body.iv },
        "wrong version": { ...body, v: 2 },
        "shorter ciphertext": { ...body, ciphertext: body.ciphertext.slice(1) },
        "longer ciphertext": { ...body, ciphertext: `${body.ciphertext}A` },
        "ciphertext not base64url": { ...body, ciphertext: `${body.ciphertext.slice(1)}+` },
        "wrong IV length": { ...body, iv: body.iv.slice(1) },
        "lifetime not on the list": { ...body, ttl: 31536000 },
        "lifetime as text": { ...body, ttl: "3600" },
      };
      const failures = [];
      for (const [name, candidate] of Object.entries(bad)) {
        const response = await h.create(candidate);
        if (response.status !== 400) {
          failures.push(`${name}: ${response.status}`);
        }
      }
      const stored = h.blobs.keys().length;
      const good = await h.create(body);
      return {
        blocked: {
          pass: failures.length === 0 && stored === 0,
          detail:
            failures.length === 0
              ? `${Object.keys(bad).length} malformed create requests all returned 400 and stored nothing. The ciphertext must be exactly ${LIMITS.ciphertextChars} characters, so the endpoint cannot hold files.`
              : `Not refused: ${failures.join("; ")}`,
        },
        control: { pass: good.status === 201, detail: `The well-formed request returned ${good.status}.` },
      };
    },
  },
  {
    id: "SC-07",
    phase: "Implementation",
    title: "The API is same-origin and JSON only",
    evidence: ["src/server/http.js"],
    async run() {
      const h = harness();
      const { body } = await sealed();
      const crossSite = await h.create(body, { headers: { "sec-fetch-site": "cross-site" } });
      const sameSite = await h.create(body, { headers: { "sec-fetch-site": "same-site" } });
      const form = await h.create(body, { headers: { "content-type": "text/plain" } });
      const stored = h.blobs.keys().length;
      const sameOrigin = await h.create(body, { headers: { "sec-fetch-site": "same-origin" } });
      const anyCors = [crossSite, sameOrigin].some((response) => response.headers.has("access-control-allow-origin"));
      return {
        blocked: {
          pass: crossSite.status === 403 && sameSite.status === 403 && form.status === 415 && stored === 0 && !anyCors,
          detail: `Requests marked cross-site and same-site by the browser returned ${statuses([crossSite, sameSite])}. A text/plain body returned ${form.status}. No response carried a CORS header.`,
        },
        control: { pass: sameOrigin.status === 201, detail: `The same request marked same-origin returned ${sameOrigin.status}.` },
      };
    },
  },
  {
    id: "SC-08",
    phase: "Design",
    title: "A changed ciphertext is detected",
    evidence: ["public/js/crypto.js", "test/crypto.test.js"],
    async run() {
      const plaintext = "synthetic secret for the tamper check";
      const { ciphertext, iv, key } = await encryptSecret(plaintext);
      const flip = (text, index) => text.slice(0, index) + (text[index] === "A" ? "B" : "A") + text.slice(index + 1);
      const attempts = {
        "ciphertext changed": [{ ciphertext: flip(ciphertext, 10), iv }, key],
        "auth tag changed": [{ ciphertext: flip(ciphertext, ciphertext.length - 3), iv }, key],
        "IV changed": [{ ciphertext, iv: flip(iv, 2) }, key],
        "wrong key": [{ ciphertext, iv }, flip(key, 5)],
      };
      const undetected = [];
      for (const [name, [record, usedKey]] of Object.entries(attempts)) {
        try {
          await decryptSecret(record, usedKey);
          undetected.push(name);
        } catch (error) {
          if (!(error instanceof DecryptError)) {
            undetected.push(`${name} (wrong error)`);
          }
        }
      }
      const roundTrip = await decryptSecret({ ciphertext, iv }, key);
      return {
        blocked: {
          pass: undetected.length === 0,
          detail:
            undetected.length === 0
              ? `${Object.keys(attempts).length} changes (ciphertext, auth tag, IV, key) each failed AES-GCM authentication.`
              : `Not detected: ${undetected.join(", ")}`,
        },
        control: { pass: roundTrip === plaintext, detail: "The untouched ciphertext decrypted to the original text." },
      };
    },
  },
  {
    id: "SC-09",
    phase: "Design",
    title: "The server never receives the key or the plaintext",
    evidence: ["public/js/create-page.js", "public/js/api.js", "public/js/crypto.js", "test/pages.test.js"],
    async run() {
      const plaintext = "synthetic-plaintext-7f3a";
      const backend = createBackend();
      const link = await submitSecret(await openCreatePage(backend), plaintext);
      const { key, id } = parseFragment(new URL(link).hash);
      const page = await openRevealPage(backend, new URL(link).hash);
      await pressReveal(page);
      const shown = page.document.getElementById("secret-output").textContent;
      const sent = JSON.stringify(backend.requests);
      const logged = backend.logLines.join("\n");
      const stored = JSON.stringify(backend.blobs.keys());
      const leaks = [sent, logged, stored].filter((text) => text.includes(key) || text.includes(plaintext)).length;
      const keysSent = backend.requests.map((request) => Object.keys(JSON.parse(request.body)).sort().join("+"));
      const urlsClean = backend.requests.every((request) => !request.url.includes("#") && !request.url.includes("?"));
      const short = await encryptSecret("a");
      const long = await encryptSecret("a".repeat(LIMITS.maxPlaintextBytes));
      const sameLength = short.ciphertext.length === long.ciphertext.length;
      return {
        blocked: {
          pass: leaks === 0 && urlsClean && keysSent.join(" | ") === "ciphertext+iv+ttl+v+verifierHash | id+verifier" && sameLength,
          detail: `Across a create and a reveal driven through the real pages, the key and the plaintext appeared in 0 requests, 0 log lines and 0 store keys. Fields sent: ${keysSent.join(" | ")}. A 1-byte and a ${LIMITS.maxPlaintextBytes}-byte secret produce ciphertexts of the same length, ${short.ciphertext.length} characters.`,
        },
        control: {
          pass: shown === plaintext && link === `${TEST_ORIGIN}/s/#${id}.${key}`,
          detail: "The key in the link fragment did decrypt the secret in the recipient's page, so it is the real key and it travels only in the link.",
        },
      };
    },
  },
  {
    id: "SC-10",
    phase: "Implementation",
    title: "A secret containing HTML is shown as text",
    evidence: ["public/js/reveal-page.js", "test/fixtures/unsafe-render.js", "test/pages.test.js"],
    async run() {
      const payload = '<script>window.__secretRan = "yes";</script><img src="x" onerror="window.__secretRan = \'yes\'"><b>bold</b>';
      const backend = createBackend();
      const link = await submitSecret(await openCreatePage(backend), payload);
      const page = await openRevealPage(backend, new URL(link).hash);
      await pressReveal(page);
      const output = page.document.getElementById("secret-output");
      const inert =
        output.textContent === payload && output.children.length === 0 && page.window.__secretRan === undefined;

      const unsafePage = await openRevealPage(createBackend(), "");
      renderSecretUnsafely(unsafePage.document.getElementById("secret-output"), payload);
      const unsafeRan = unsafePage.window.__secretRan === "yes";
      const safePage = await openRevealPage(createBackend(), "");
      renderSecret(safePage.document.getElementById("secret-output"), payload);
      return {
        blocked: {
          pass: inert && safePage.window.__secretRan === undefined,
          detail: `A secret made of a <script>, an <img onerror> and a <b> was revealed through the real page: it appeared character for character, created ${output.children.length} elements and ran no script.`,
        },
        control: {
          pass: unsafeRan,
          detail: "The same secret given to a fixture renderer that parses HTML did run its script in the same test browser, so the test can see script execution.",
        },
      };
    },
  },
  {
    id: "SC-11",
    phase: "Implementation",
    title: "Static files are served with the security headers",
    evidence: ["public/_headers", "scripts/lib/policy.mjs", "test/fixtures/bad-headers/_headers"],
    async run() {
      const rules = parseHeadersFile(await read("public/_headers"));
      const paths = ["/", "/s/", "/js/crypto.js", "/css/app.css", "/.well-known/security.txt", "/no-such-page"];
      const problems = paths.flatMap((pathname) =>
        checkHeaderPolicy(headersForPath(rules, pathname), "static").map((problem) => `${pathname}: ${problem}`),
      );
      const badRules = parseHeadersFile(await read("test/fixtures/bad-headers/_headers"));
      const badProblems = checkHeaderPolicy(headersForPath(badRules, "/"), "static");
      const csp = headersForPath(rules, "/").get("content-security-policy");
      return {
        blocked: {
          pass: problems.length === 0,
          detail:
            problems.length === 0
              ? `public/_headers gives all ${paths.length} sampled paths the full header set. The policy is: ${csp}`
              : problems.join("; "),
        },
        control: {
          pass: badProblems.length >= 5,
          detail: `The fixture headers file (inline script, a CDN origin, no HSTS) was rejected with ${badProblems.length} violations.`,
        },
      };
    },
  },
  {
    id: "SC-12",
    phase: "Implementation",
    title: "Every API response carries the security headers",
    evidence: ["src/server/http.js", "test/handlers.test.js"],
    async run() {
      const h = harness();
      const { body } = await sealed();
      const created = await h.create(body);
      const { id } = await created.clone().json();
      const failing = harness(() => ({
        intake: async () => {
          throw new Error("store down");
        },
      }));
      const closed = harness();
      await closed.blobs.set(OWNER_SWITCH_KEY, "closed");
      const responses = [
        created,
        await h.reveal({ id }),
        await h.reveal({ id }),
        await h.create({ ...body, v: 9 }),
        await h.create("x".repeat(LIMITS.maxCreateBodyBytes + 1)),
        await h.create(body, { headers: { "content-type": "text/plain" } }),
        await h.create(body, { headers: { "sec-fetch-site": "cross-site" } }),
        await h.create(null, { method: "GET" }),
        await closed.create(body),
        await failing.create(body),
      ];
      const seen = responses.map((response) => response.status);
      const problems = responses.flatMap((response) =>
        checkHeaderPolicy(response.headers, "api").map((problem) => `${response.status}: ${problem}`),
      );
      const bare = checkHeaderPolicy(new Response("{}").headers, "api");
      return {
        blocked: {
          pass: problems.length === 0 && new Set(seen).size === 10,
          detail:
            problems.length === 0
              ? `Responses with status ${seen.join(", ")} all carried no-store, nosniff, HSTS, no-referrer and a deny-all CSP.`
              : problems.join("; "),
        },
        control: {
          pass: bare.length >= 5,
          detail: `A bare response with no headers set was rejected with ${bare.length} violations.`,
        },
      };
    },
  },
  {
    id: "SC-13",
    phase: "Implementation",
    title: "No inline script and no third-party origin",
    evidence: ["public/index.html", "public/s/index.html", "scripts/lib/policy.mjs", "test/fixtures/bad-html/inline-script.html"],
    async run() {
      const publicDir = path.join(ROOT, "public");
      const files = (await readdir(publicDir, { recursive: true, withFileTypes: true }))
        .filter((entry) => entry.isFile())
        .map((entry) => path.relative(publicDir, path.join(entry.parentPath, entry.name)).split(path.sep).join("/"))
        .sort();
      const pages = files.filter((file) => file.endsWith(".html"));
      const problems = [];
      for (const page of pages) {
        problems.push(...checkHtml(await read(`public/${page}`)).map((problem) => `${page}: ${problem}`));
      }
      // No file the site serves may name another origin, apart from the SVG
      // namespace and the approved fields of security.txt (checked by SC-19).
      for (const file of files) {
        problems.push(...checkServedOrigins(file, await read(`public/${file}`)));
      }
      const bad = [
        ...checkHtml(await read("test/fixtures/bad-html/inline-script.html")),
        ...checkServedOrigins("js/fixture.js", 'fetch("https://tracker.example/collect")'),
      ];
      return {
        blocked: {
          pass: problems.length === 0 && pages.length === 3,
          detail:
            problems.length === 0
              ? `${pages.length} pages (${pages.join(", ")}) have no inline script, style or event handler, and load everything from this site. ${files.length} served files name no other origin.`
              : problems.join("; "),
        },
        control: {
          pass: bad.length >= 6,
          detail: `The fixture page (inline script, CDN script, inline style, onload) and a script naming another origin were rejected with ${bad.length} violations.`,
        },
      };
    },
  },
  {
    id: "SC-14",
    phase: "Design",
    title: "Ids cannot be guessed",
    evidence: ["src/server/ids.js", "src/server/validate.js", "public/js/limits.js"],
    async run() {
      const requested = [];
      const spy = {
        getRandomValues(array) {
          requested.push(array.length);
          return globalThis.crypto.getRandomValues(array);
        },
      };
      const sample = 2000;
      const ids = new Set(Array.from({ length: sample }, () => newId(3600, NOW, spy)));
      const fromCsprng = requested.length === sample && requested.every((length) => length === LIMITS.idRandomBytes);
      const wellFormed = [...ids].every((id) => ID_PATTERN.test(id));

      const h = harness();
      const real = await createOne(h);
      const readsBefore = h.calls.get;
      const guesses = ["1", "abc123", real.id.slice(0, -1), `${real.id}A`, real.id.toUpperCase(), `../${real.id}`, 42, null];
      const results = [];
      for (const guess of guesses) {
        results.push((await h.reveal({ id: guess })).status);
      }
      const readsForMalformed = h.calls.get - readsBefore;
      const wrong = await h.reveal({ id: newId(3600, NOW) });
      const right = await h.reveal({ id: real.id });
      return {
        blocked: {
          pass:
            fromCsprng &&
            wellFormed &&
            ids.size === sample &&
            results.every((status) => status === 400) &&
            readsForMalformed === 0 &&
            wrong.status === 404,
          detail: `Each id takes ${LIMITS.idRandomBytes} bytes (${LIMITS.idRandomBytes * 8} bits) from crypto.getRandomValues. ${sample} generated ids were all different. ${guesses.length} malformed ids returned 400 with ${readsForMalformed} store reads. A well-formed id that was never issued returned ${wrong.status}.`,
        },
        control: { pass: right.status === 200, detail: `The id the server issued returned ${right.status}.` },
      };
    },
  },
  {
    id: "SC-15",
    phase: "Operations",
    title: "Logs hold no secret, ciphertext or full id",
    evidence: ["src/server/log.js", "src/server/handlers.js", "docs/operations.md"],
    async run() {
      const h = harness();
      const { body } = await sealed();
      const created = await h.create(body, { headers: { "x-forwarded-for": "203.0.113.7", "user-agent": "synthetic-agent" } });
      const { id } = await created.json();
      await h.reveal({ id });
      await h.reveal({ id });
      await h.create({ ...body, filename: "x" });
      const text = h.logLines.join("\n");
      const forbidden = [body.ciphertext, body.iv, body.verifierHash, verifiers.get(body.verifierHash), id, id.split(".")[1], "203.0.113.7", "synthetic-agent"];
      const leaked = forbidden.filter((value) => text.includes(value)).length;
      const dropped = [];
      createLogger((line) => dropped.push(line))("probe", { route: "create", ciphertext: "CIPHERTEXT", id: "FULL-ID", ip: "203.0.113.7" });
      const events = h.logLines.map((line) => JSON.parse(line));
      const createdEvent = events.find((event) => event.event === "secret_created");
      const revealedEvent = events.find((event) => event.event === "secret_revealed");
      return {
        blocked: {
          pass: leaked === 0 && dropped[0] === '{"event":"probe","route":"create"}',
          detail: `${h.logLines.length} log lines from a create, two reveals and a refused request contained 0 of: ciphertext, IV, verifier, verifier hash, full id, id random part, client address, user agent. The logger dropped fields that are not on its list.`,
        },
        control: {
          pass: /^[0-9a-f]{8}$/.test(createdEvent?.idTag ?? "") && createdEvent.idTag === revealedEvent?.idTag,
          detail: "The create and reveal events were logged and share a one-way 8-character tag, so one secret's life can still be followed.",
        },
      };
    },
  },
  {
    id: "SC-16",
    phase: "Operations",
    title: "Intake can be closed, by the owner or by the hourly threshold",
    evidence: ["src/server/store.js", "src/server/handlers.js", "docs/operations.md", "test/handlers.test.js"],
    async run() {
      const h = harness();
      const { body } = await sealed();
      const early = await createOne(h);
      await h.blobs.set(OWNER_SWITCH_KEY, "closed");
      const refused = await h.create(body);
      const stillReadable = await h.reveal({ id: early.id });
      await h.sweep({ intakeThreshold: 2 });
      const stillClosed = (await h.blobs.get(OWNER_SWITCH_KEY)) === "closed";

      // The owner closes intake while a sweep that is about to lift the brake
      // is paused. The sweep must not undo the owner's switch.
      let release;
      const paused = new Promise((resolve) => (release = resolve));
      const racing = harness(createSecretStore, (blobs) => ({
        ...blobs,
        get: async (key) => {
          const value = await blobs.get(key);
          if (key === BRAKE_KEY) {
            await paused;
          }
          return value;
        },
      }));
      await racing.blobs.set(BRAKE_KEY, "full");
      const sweeping = racing.sweep({ intakeThreshold: 2 });
      await new Promise((resolve) => setTimeout(resolve, 10));
      await racing.blobs.set(OWNER_SWITCH_KEY, "closed");
      release();
      const raced = await sweeping;

      const capped = harness();
      await capped.create(body);
      await capped.create(body);
      const atThreshold = await capped.sweep({ intakeThreshold: 2 });
      const overThreshold = await capped.create(body);
      capped.state.now = NOW + 2 * HOUR;
      const afterExpiry = await capped.sweep({ intakeThreshold: 2 });
      const reopened = await capped.create(body);
      return {
        blocked: {
          pass:
            refused.status === 503 &&
            stillClosed &&
            raced.intake === "closed" &&
            atThreshold.intake === "full" &&
            overThreshold.status === 503 &&
            afterExpiry.deleted === 2,
          detail: `With the owner's switch set, a create returned ${refused.status} and the sweep left the switch alone. With the owner closing intake while a sweep was lifting the brake, intake ended "${raced.intake}". With the threshold set to 2 and 2 secrets stored, the sweep closed intake and the next create returned ${overThreshold.status}.`,
        },
        control: {
          pass: stillReadable.status === 200 && afterExpiry.intake === "open" && reopened.status === 201,
          detail: `A secret stored earlier could still be read (${stillReadable.status}) while intake was closed. Once the stored secrets expired, the sweep lifted its brake and a create returned ${reopened.status}.`,
        },
      };
    },
  },
  {
    id: "SC-17",
    phase: "Implementation",
    title: "API functions are POST-only, rate limited per IP, and keep previews off the production store",
    evidence: ["netlify/functions/create.mjs", "netlify/functions/reveal.mjs", "netlify/functions/sweep.mjs", "src/server/store.js"],
    async run() {
      const create = (await load("netlify/functions/create.mjs")).config;
      const reveal = (await load("netlify/functions/reveal.mjs")).config;
      const sweep = (await load("netlify/functions/sweep.mjs")).config;
      const problems = [
        ...checkApiFunctionConfig(create).map((problem) => `create: ${problem}`),
        ...checkApiFunctionConfig(reveal).map((problem) => `reveal: ${problem}`),
      ];
      if (sweep.path !== undefined || typeof sweep.schedule !== "string") {
        problems.push("sweep: must be schedule-only, with no URL");
      }
      // Each function picks its store from the deploy context Netlify passes it.
      for (const name of ["create", "reveal", "sweep"]) {
        const source = await read(`netlify/functions/${name}.mjs`);
        if (!source.includes("storeNameForContext(context?.deploy?.context)") || /STORE_NAME/.test(source)) {
          problems.push(`${name}: does not choose its store by deploy context`);
        }
      }
      const contexts = ["production", "deploy-preview", "branch-deploy", "dev", undefined, "Production"];
      const chosen = contexts.map((context) => storeNameForContext(context));
      if (chosen.filter((name) => name === STORE_NAME).length !== 1 || chosen[0] !== STORE_NAME) {
        problems.push("a context other than production would use the production store");
      }
      const bad = checkApiFunctionConfig((await load("test/fixtures/bad-function-config.js")).config);
      const limit = (config) => `${config.rateLimit.windowLimit} per ${config.rateLimit.windowSize} s`;
      return {
        blocked: {
          pass: problems.length === 0,
          detail:
            problems.length === 0
              ? `Config read from the function files: create is POST ${create.path}, ${limit(create)} per IP; reveal is POST ${reveal.path}, ${limit(reveal)} per IP; sweep has a schedule and no URL. All three choose their store by deploy context, and of ${contexts.length} contexts tried only "production" maps to the production store. The limit and the context are supplied by Netlify and are not exercised here.`
              : problems.join("; "),
        },
        control: {
          pass: bad.length >= 3,
          detail: `A fixture config with no rate limit and no method restriction was rejected with ${bad.length} violations.`,
        },
      };
    },
  },
  {
    id: "SC-18",
    phase: "Verification",
    title: "CI actions are pinned, the token is read-only, and a ruleset requires the job",
    evidence: [".github/workflows/ci.yml", ".github/rulesets/main.json", "scripts/lib/policy.mjs", "test/fixtures/bad-workflow/unpinned.yml", "test/fixtures/bad-ruleset/main.json"],
    async run() {
      const directory = ".github/workflows";
      const files = (await readdir(path.join(ROOT, directory))).filter((file) => /\.ya?ml$/.test(file)).sort();
      const problems = [];
      let actions = 0;
      for (const file of files) {
        const text = await read(`${directory}/${file}`);
        actions += (text.match(/^\s*(?:-\s*)?uses:/gm) ?? []).length;
        problems.push(...checkWorkflow(text).map((problem) => `${file}: ${problem}`));
      }
      const workflowTexts = await Promise.all(files.map((file) => read(`${directory}/${file}`)));
      const ruleset = JSON.parse(await read(".github/rulesets/main.json"));
      problems.push(...checkRuleset(ruleset, workflowTexts).map((problem) => `ruleset: ${problem}`));
      const required = ruleset.rules.find((rule) => rule.type === "required_status_checks").parameters.required_status_checks;
      const bad = checkWorkflow(await read("test/fixtures/bad-workflow/unpinned.yml"));
      const badRuleset = checkRuleset(JSON.parse(await read("test/fixtures/bad-ruleset/main.json")), workflowTexts);
      return {
        blocked: {
          pass: problems.length === 0 && files.length > 0 && actions > 0,
          detail:
            problems.length === 0
              ? `${files.length} workflow (${files.join(", ")}): top-level permissions are contents: read, and all ${actions} action references are pinned to a 40-character commit SHA. The committed ruleset requires the check "${required.map((check) => check.context).join('", "')}", which is the workflow's job, plus pull requests and no force push or deletion. The ruleset is a file only: it has not been applied to any repository.`
              : problems.join("; "),
        },
        control: {
          pass: bad.length === 3 && badRuleset.length >= 5,
          detail: `The fixture workflow (tag pin, write-all, pull_request_target) was rejected with ${bad.length} violations, and a fixture ruleset requiring a check no job reports, with a bypass, with ${badRuleset.length}.`,
        },
      };
    },
  },
  {
    id: "SC-19",
    phase: "Operations",
    title: "Disclosure route is published and uses no email",
    evidence: ["public/.well-known/security.txt", "SECURITY.md"],
    async run() {
      const securityTxt = await read("public/.well-known/security.txt");
      const policy = await read("SECURITY.md");
      // The real date on purpose: this check starts failing when the file expires.
      const problems = checkSecurityTxt(securityTxt, Date.now());
      const contact = /^Contact:\s*(\S+)/m.exec(securityTxt)?.[1] ?? "";
      if (!policy.includes(contact)) {
        problems.push("SECURITY.md does not name the same contact URL");
      }
      if (/mailto:|[\w.+-]+@[\w-]+\.[\w.]+/.test(policy)) {
        problems.push("SECURITY.md contains an email address");
      }
      const bad = checkSecurityTxt(await read("test/fixtures/bad-security.txt"), Date.now());
      return {
        blocked: {
          pass: problems.length === 0,
          detail:
            problems.length === 0
              ? "security.txt has an https contact (GitHub private vulnerability reporting), an expiry date in the future and no email address. SECURITY.md names the same contact."
              : problems.join("; "),
        },
        control: {
          pass: bad.length >= 3,
          detail: `A fixture security.txt with a mailto contact and a past expiry date was rejected with ${bad.length} violations.`,
        },
      };
    },
  },
  {
    id: "SC-20",
    phase: "Implementation",
    title: "Errors say nothing about the inside",
    evidence: ["src/server/http.js", "src/server/handlers.js"],
    async run() {
      const marker = "internal-detail-51c2";
      const h = harness(() => ({
        intake: async () => "open",
        put: async () => {
          throw new TypeError(`${marker} at /srv/store.js:12`);
        },
        consume: async () => {
          throw new TypeError(`${marker} at /srv/store.js:40`);
        },
      }));
      const { body } = await sealed();
      const createFailed = await h.create(body);
      const revealFailed = await h.reveal({ id: newId(3600, NOW) });
      const bodies = [await createFailed.text(), await revealFailed.text()];
      const echoed = await (await h.create(`{"v":1,"note":"${marker}"}`)).text();
      const leaked = [...bodies, echoed, ...h.logLines].filter((text) => text.includes(marker)).length;
      const logged = h.logLines.filter((line) => line.includes('"errorName":"TypeError"')).length;
      return {
        blocked: {
          pass: createFailed.status === 500 && revealFailed.status === 500 && bodies.every((text) => text === '{"error":"internal"}') && leaked === 0,
          detail: `When the store threw, both endpoints returned 500 with the fixed body {"error":"internal"}. The exception text appeared in 0 responses and 0 log lines, and a refused request was not echoed back.`,
        },
        control: {
          pass: logged === 2,
          detail: `Both failures were still logged, by error class only (${logged} lines), so they are not silent.`,
        },
      };
    },
  },
  {
    id: "SC-21",
    phase: "Design",
    title: "A reader paused past expiry cannot win a second time",
    evidence: ["src/server/store.js", "test/fixtures/broken-stores.js", "test/handlers.test.js"],
    async run() {
      // Reader A reads the ciphertext one second before expiry and stalls.
      // Reader B reveals it. The id expires, and a sweep well past the claim
      // grace period removes B's claim marker. Then A carries on.
      const race = async (storeFactory) => {
        let release = null;
        let stalled = false;
        const h = harness(storeFactory, (blobs) => ({
          ...blobs,
          get: async (key) => {
            const value = await blobs.get(key);
            if (key.startsWith("s/") && release === null && !stalled) {
              stalled = true;
              await new Promise((resolve) => (release = resolve));
            }
            return value;
          },
        }));
        stalled = true;
        const { id } = await createOne(h, "paused reader", 3600);
        stalled = false;
        h.state.now = NOW + HOUR - 1000;
        const readerA = h.reveal({ id });
        await new Promise((resolve) => setTimeout(resolve, 10));
        const readerB = await h.reveal({ id });
        h.state.now = NOW + HOUR + (CLAIM_GRACE_SECONDS + 60) * 1000;
        const swept = await h.sweep();
        release();
        const a = await readerA;
        return { statuses: [a.status, readerB.status], swept };
      };
      const fixed = await race(createSecretStore);
      const broken = await race(createNoRecheckStore);
      return {
        blocked: {
          pass: fixed.statuses.join(",") === "404,200" && fixed.swept.deleted >= 1,
          detail: `Reader B got ${fixed.statuses[1]}. Reader A, resumed after the expiry and a sweep that deleted ${fixed.swept.deleted} entries, got ${fixed.statuses[0]}: the claim succeeds but the expiry is checked again before anything is returned.`,
        },
        control: {
          pass: broken.statuses.join(",") === "200,200",
          detail: `The same interleaving against a fixture store without that second check returned ${broken.statuses.join(" and ")}: two readers got the secret.`,
        },
      };
    },
  },
  {
    id: "SC-22",
    phase: "Design",
    title: "Knowing the id alone cannot burn a secret",
    evidence: ["public/js/crypto.js", "src/server/handlers.js", "src/server/validate.js", "test/fixtures/broken-stores.js"],
    async run() {
      const h = harness();
      const { id, verifier, key } = await createOne(h, "needs the verifier");
      const idOnly = await h.revealRaw({ id });
      const wrong = await h.revealRaw({ id, verifier: strayVerifier() });
      const keyAsVerifier = await h.revealRaw({ id, verifier: key });
      const stillStored = h.blobs.keys().includes(`s/${id}`) && !h.blobs.keys().includes(`c/${id}`);
      const right = await h.revealRaw({ id, verifier });

      const broken = harness(createNoVerifierStore);
      const victim = await createOne(broken, "burnable");
      const attacker = await broken.revealRaw({ id: victim.id, verifier: strayVerifier() });
      const recipient = await broken.revealRaw({ id: victim.id, verifier: victim.verifier });
      return {
        blocked: {
          pass: idOnly.status === 400 && wrong.status === 404 && keyAsVerifier.status === 404 && stillStored,
          detail: `A reveal with the id alone returned ${idOnly.status}, with a wrong verifier ${wrong.status}, and with the encryption key in place of the verifier ${keyAsVerifier.status}. The secret was still stored and unclaimed afterwards.`,
        },
        control: {
          pass: right.status === 200 && attacker.status === 200 && recipient.status === 404,
          detail: `The verifier derived from the link's key returned ${right.status}. Against a fixture store that skips the check, a wrong verifier got ${attacker.status} and the real recipient then got ${recipient.status}.`,
        },
      };
    },
  },
];

/**
 * Run every check.
 * @returns {Promise<Array<{id, phase, title, evidence, blocked, control, pass}>>}
 */
export async function runSecurityChecks() {
  const results = [];
  for (const { run, ...meta } of CHECKS) {
    let outcome;
    try {
      outcome = await run();
    } catch (error) {
      const failed = { pass: false, detail: `The check itself failed to run: ${error?.message ?? error}` };
      outcome = { blocked: failed, control: failed };
    }
    results.push({ ...meta, ...outcome, pass: outcome.blocked.pass && outcome.control.pass });
  }
  return results;
}

export const SDLC_PHASES = ["Requirements", "Design", "Implementation", "Verification", "Release", "Operations"];
