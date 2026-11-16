// End to end over real HTTP, against the local stand-in server. Each test
// starts the server on a free port and stops it before it finishes.
//
// "emulator" mode runs the real files in netlify/functions with the real
// @netlify/blobs client and its local BlobsServer. "memory" mode runs the same
// handlers on the in-memory store. Neither is Netlify: there is no CDN, no
// TLS and no rate limiter here.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { decryptSecret, encryptSecret, redemptionProof } from "../public/js/crypto.js";
import { checkHeaderPolicy } from "../scripts/lib/policy.mjs";
import { runLiveCheck } from "../scripts/live-check.mjs";
import { startLocalServer } from "../scripts/local-server.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const post = (base, pathname, body) =>
  fetch(base + pathname, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

test("emulator mode: the real function files create, reveal once and refuse a second read", async () => {
  const server = await startLocalServer({ mode: "emulator" });
  try {
    const { ciphertext, iv, key } = await encryptSecret("over real HTTP");
    const { verifier, verifierHash } = await redemptionProof(key);
    const created = await post(server.url, "/api/secrets", { v: 1, ciphertext, iv, ttl: 3600, verifierHash });
    assert.equal(created.status, 201);
    assert.deepEqual(checkHeaderPolicy(created.headers, "api"), []);
    const { id } = await created.json();

    const viaGet = await fetch(`${server.url}/api/secrets/reveal`);
    assert.notEqual(viaGet.status, 200);

    const first = await post(server.url, "/api/secrets/reveal", { id, verifier });
    assert.equal(first.status, 200);
    assert.equal(await decryptSecret(await first.json(), key), "over real HTTP");

    const second = await post(server.url, "/api/secrets/reveal", { id, verifier });
    assert.equal(second.status, 404);
    assert.deepEqual(await second.json(), { error: "not_found" });
  } finally {
    await server.close();
  }
});

test("static files are served with the headers from public/_headers", async () => {
  const server = await startLocalServer({ mode: "memory" });
  try {
    for (const [pathname, type] of [["/", "text/html"], ["/s/", "text/html"], ["/js/crypto.js", "text/javascript"], ["/css/app.css", "text/css"], ["/.well-known/security.txt", "text/plain"]]) {
      const response = await fetch(server.url + pathname);
      assert.equal(response.status, 200, pathname);
      assert.ok(response.headers.get("content-type").startsWith(type), pathname);
      assert.deepEqual(checkHeaderPolicy(response.headers, "static"), [], pathname);
    }
    const missing = await fetch(`${server.url}/no-such-page`);
    assert.equal(missing.status, 404);
    assert.deepEqual(checkHeaderPolicy(missing.headers, "static"), []);
    // The headers file itself and anything outside public/ are not served.
    assert.equal((await fetch(`${server.url}/_headers`)).status, 404);
    assert.equal((await fetch(`${server.url}/..%2Fpackage.json`)).status, 404);
    assert.equal((await fetch(`${server.url}/%2e%2e/%2e%2e/package.json`)).status, 404);
  } finally {
    await server.close();
  }
});

test("the live-check script passes against the stand-in, memory mode", async () => {
  const server = await startLocalServer({ mode: "memory", log: () => {} });
  try {
    const result = await runLiveCheck(server.url, { readers: 8 });
    assert.equal(result.pass, true, JSON.stringify(result.checks, null, 2));
    const names = result.checks.map((check) => check.name);
    for (const expected of ["static headers as served", "create", "simultaneous readers", "second read fails", "GET does not consume", "bad input is refused"]) {
      assert.ok(names.includes(expected), expected);
    }
    // TLS and rate limiting cannot be checked locally, and the script says so.
    assert.deepEqual(result.checks.filter((check) => check.skipped).map((check) => check.name), ["http redirects to https", "rate limit", "previous deploy"]);
    assert.ok(names.includes("the id alone cannot burn a secret"));
  } finally {
    await server.close();
  }
});

test("the live-check script passes against the stand-in, emulator mode, one reader at a time", async () => {
  // One reader, because the local BlobsServer does not make create-only
  // writes atomic. See scripts/race-probe.mjs.
  const server = await startLocalServer({ mode: "emulator" });
  try {
    const result = await runLiveCheck(server.url, { readers: 1 });
    assert.equal(result.pass, true, JSON.stringify(result.checks, null, 2));
  } finally {
    await server.close();
  }
});

test("the live-check script reports an earlier deploy whose API still answers", async () => {
  const current = await startLocalServer({ mode: "memory", log: () => {} });
  const previous = await startLocalServer({ mode: "memory", log: () => {} });
  try {
    const result = await runLiveCheck(current.url, { readers: 1, previousUrl: previous.url });
    const probe = result.checks.find((check) => check.name === "previous deploy");
    assert.equal(probe.pass, false);
    assert.match(probe.detail, /still answers/);
  } finally {
    await current.close();
    await previous.close();
  }
});

test("the deploy script only plans unless told to deploy", () => {
  const result = spawnSync(process.execPath, ["scripts/deploy.mjs", "--json"], { cwd: ROOT, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  const plan = JSON.parse(result.stdout);
  assert.equal(plan.confirmed, false);
  assert.equal(plan.deployed, false);
  assert.deepEqual(plan.plan.map((step) => step.split(" ").slice(0, 2).join(" ")), ["npm ci", "node demo.mjs", "netlify deploy", "node scripts/live-check.mjs"]);
});
