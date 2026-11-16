import assert from "node:assert/strict";
import { test } from "node:test";

import { decryptSecret, encryptSecret } from "../public/js/crypto.js";
import { LIMITS } from "../public/js/limits.js";
import { checkHeaderPolicy } from "../scripts/lib/policy.mjs";
import { handleCreate, handleReveal, handleSweep } from "../src/server/handlers.js";
import { API_HEADERS, ERRORS } from "../src/server/http.js";
import { newId } from "../src/server/ids.js";
import { LOG_FIELDS, createLogger, idTag } from "../src/server/log.js";
import { MemoryBlobs } from "../src/server/memory-blobs.js";
import { INTAKE_KEY, createSecretStore } from "../src/server/store.js";
import { createReadThenDeleteStore, createReplayStore } from "./fixtures/broken-stores.js";

const ORIGIN = "https://burn-note.test";
const NOW = Date.UTC(2026, 0, 15, 12, 0, 0);

function setup(storeFactory = createSecretStore) {
  const blobs = new MemoryBlobs();
  const logLines = [];
  const state = { now: NOW };
  const options = { store: storeFactory(blobs), now: () => state.now, log: createLogger((line) => logLines.push(line)) };
  const request = (pathname, body, { method = "POST", headers = {} } = {}) =>
    new Request(ORIGIN + pathname, {
      method,
      headers: { "content-type": "application/json", ...headers },
      body: method === "POST" ? (typeof body === "string" ? body : JSON.stringify(body)) : undefined,
    });
  return {
    blobs,
    logLines,
    state,
    options,
    create: (body, extra) => handleCreate(request("/api/secrets", body, extra), options),
    reveal: (body, extra) => handleReveal(request("/api/secrets/reveal", body, extra), options),
  };
}

async function sealed(plaintext = "synthetic secret", ttl = 3600) {
  const { ciphertext, iv, key } = await encryptSecret(plaintext);
  return { body: { v: 1, ciphertext, iv, ttl }, key };
}

test("create stores a ciphertext and reveal returns it once", async () => {
  const app = setup();
  const { body, key } = await sealed("the launch code is 0000");
  const created = await app.create(body);
  assert.equal(created.status, 201);
  const { id, expiresAt } = await created.json();
  assert.equal(expiresAt, Math.floor(NOW / 1000) + 3600);

  const first = await app.reveal({ id });
  assert.equal(first.status, 200);
  const record = await first.json();
  assert.deepEqual(Object.keys(record).sort(), ["ciphertext", "iv", "v"]);
  assert.equal(await decryptSecret(record, key), "the launch code is 0000");
});

test("a second read of the same id fails and the ciphertext is gone", async () => {
  const app = setup();
  const { id } = await (await app.create((await sealed()).body)).json();
  assert.equal((await app.reveal({ id })).status, 200);
  const second = await app.reveal({ id });
  assert.equal(second.status, 404);
  assert.deepEqual(await second.json(), { error: "not_found" });
  assert.deepEqual(app.blobs.keys(), [`c/${id}`]);
});

test("negative control: a store that never deletes lets the second read through", async () => {
  const app = setup(createReplayStore);
  const { id } = await (await app.create((await sealed()).body)).json();
  assert.equal((await app.reveal({ id })).status, 200);
  assert.equal((await app.reveal({ id })).status, 200);
});

test("of many simultaneous readers exactly one gets the ciphertext", async () => {
  const app = setup();
  const { id } = await (await app.create((await sealed()).body)).json();
  const responses = await Promise.all(Array.from({ length: 25 }, () => app.reveal({ id })));
  const statuses = responses.map((response) => response.status).sort();
  assert.equal(statuses.filter((status) => status === 200).length, 1);
  assert.equal(statuses.filter((status) => status === 404).length, 24);
});

test("negative control: read-then-delete without a claim lets several readers win", async () => {
  const app = setup(createReadThenDeleteStore);
  const { id } = await (await app.create((await sealed()).body)).json();
  const responses = await Promise.all(Array.from({ length: 25 }, () => app.reveal({ id })));
  assert.ok(responses.filter((response) => response.status === 200).length > 1);
});

test("never-issued, expired and already-read ids all get the same answer", async () => {
  const app = setup();
  const { id: readId } = await (await app.create((await sealed()).body)).json();
  await app.reveal({ id: readId });
  const { id: expiredId } = await (await app.create((await sealed()).body)).json();
  const bodies = [];
  for (const [id, at] of [[readId, NOW], [newId(3600, NOW), NOW], [expiredId, NOW + 3601 * 1000]]) {
    app.state.now = at;
    const response = await app.reveal({ id });
    assert.equal(response.status, 404);
    bodies.push(await response.text());
  }
  assert.deepEqual(new Set(bodies), new Set(['{"error":"not_found"}']));
});

test("an expired id is refused without a store read", async () => {
  let reads = 0;
  const blobs = new MemoryBlobs();
  const counted = { get: (...args) => ((reads += 1), blobs.get(...args)), set: (...args) => blobs.set(...args), delete: (...args) => blobs.delete(...args) };
  const options = { store: createSecretStore(counted), now: () => NOW + 2 * 3600 * 1000, log: () => {} };
  const id = newId(3600, NOW);
  const response = await handleReveal(
    new Request(`${ORIGIN}/api/secrets/reveal`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ id }) }),
    options,
  );
  assert.equal(response.status, 404);
  assert.equal(reads, 0);
});

test("an oversized payload is refused, declared or streamed", async () => {
  const app = setup();
  const huge = "x".repeat(LIMITS.maxCreateBodyBytes + 1);
  const declared = await handleCreate(
    new Request(`${ORIGIN}/api/secrets`, { method: "POST", headers: { "content-type": "application/json", "content-length": String(huge.length) }, body: huge }),
    app.options,
  );
  assert.equal(declared.status, 413);
  const streamed = await handleCreate(
    new Request(`${ORIGIN}/api/secrets`, { method: "POST", headers: { "content-type": "application/json" }, body: new Blob([huge]).stream(), duplex: "half" }),
    app.options,
  );
  assert.equal(streamed.status, 413);
  // A Content-Length that lies low does not help: the bytes are counted.
  const lying = await handleCreate(
    new Request(`${ORIGIN}/api/secrets`, { method: "POST", headers: { "content-type": "application/json", "content-length": "10" }, body: new Blob([huge]).stream(), duplex: "half" }),
    app.options,
  );
  assert.equal(lying.status, 413);
  assert.equal((await app.reveal(JSON.stringify({ id: "x".repeat(LIMITS.maxRevealBodyBytes) }))).status, 413);
  assert.deepEqual(app.blobs.keys(), []);
  // Control: the largest valid secret is accepted.
  assert.equal((await app.create((await sealed("x".repeat(LIMITS.maxPlaintextBytes))).body)).status, 201);
});

test("wrong method, media type or origin is refused before the body is read", async () => {
  const app = setup();
  const { body } = await sealed();
  for (const method of ["GET", "HEAD", "PUT", "DELETE", "OPTIONS"]) {
    const response = await app.create(body, { method });
    assert.equal(response.status, 405);
    assert.equal(response.headers.get("allow"), "POST");
  }
  assert.equal((await app.create(body, { headers: { "content-type": "application/x-www-form-urlencoded" } })).status, 415);
  assert.equal((await app.create(body, { headers: { "content-type": "text/plain" } })).status, 415);
  assert.equal((await app.create(body, { headers: { "sec-fetch-site": "cross-site" } })).status, 403);
  assert.equal((await app.reveal({ id: newId(3600, NOW) }, { headers: { "sec-fetch-site": "same-site" } })).status, 403);
  assert.deepEqual(app.blobs.keys(), []);
  assert.equal((await app.create(body, { headers: { "content-type": "application/json; charset=utf-8", "sec-fetch-site": "same-origin" } })).status, 201);
});

test("malformed JSON and malformed bodies get 400 and store nothing", async () => {
  const app = setup();
  const { body } = await sealed();
  for (const bad of ["", "{", "null", "[]", '"text"', JSON.stringify({ ...body, extra: true }), new Uint8Array([0xff, 0xfe])]) {
    const response = await handleCreate(
      new Request(`${ORIGIN}/api/secrets`, { method: "POST", headers: { "content-type": "application/json" }, body: bad }),
      app.options,
    );
    assert.equal(response.status, 400);
  }
  assert.deepEqual(app.blobs.keys(), []);
});

test("every response carries the API security headers", async () => {
  const app = setup();
  const { body } = await sealed();
  const created = await app.create(body);
  const { id } = await created.clone().json();
  const responses = [
    created,
    await app.reveal({ id }),
    await app.reveal({ id }),
    await app.create({ nope: true }),
    await app.create(body, { method: "GET" }),
    await app.create(body, { headers: { "content-type": "text/html" } }),
  ];
  for (const response of responses) {
    assert.deepEqual(checkHeaderPolicy(response.headers, "api"), [], `status ${response.status}`);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.has("access-control-allow-origin"), false);
  }
  // Negative control: the policy function does reject a response with no headers.
  assert.ok(checkHeaderPolicy(new Response("{}").headers, "api").length >= 5);
  assert.ok(Object.isFrozen(API_HEADERS));
});

test("errors use a fixed vocabulary and never echo the request or the exception", async () => {
  const marker = "internal-detail-51c2";
  const app = setup(() => ({
    intake: async () => "open",
    put: async () => {
      throw new RangeError(marker);
    },
    consume: async () => {
      throw new RangeError(marker);
    },
  }));
  const { body } = await sealed();
  const responses = [await app.create(body), await app.reveal({ id: newId(3600, NOW) }), await app.create(`{"note":"${marker}"}`)];
  for (const response of responses) {
    const payload = await response.json();
    assert.deepEqual(Object.keys(payload), ["error"]);
    assert.ok(payload.error in ERRORS);
    assert.equal(response.status, ERRORS[payload.error]);
  }
  assert.equal(app.logLines.join("\n").includes(marker), false);
  assert.equal(app.logLines.filter((line) => line.includes('"errorName":"RangeError"')).length, 2);
});

test("logs never contain the ciphertext, the IV or the full id", async () => {
  const app = setup();
  const { body } = await sealed();
  const { id } = await (await app.create(body)).json();
  await app.reveal({ id });
  await app.reveal({ id });
  const text = app.logLines.join("\n");
  for (const forbidden of [body.ciphertext, body.iv, id, id.split(".")[1]]) {
    assert.equal(text.includes(forbidden), false);
  }
  assert.ok(text.includes(idTag(id)));
  assert.equal(app.logLines.length, 3);
  for (const line of app.logLines) {
    for (const field of Object.keys(JSON.parse(line))) {
      assert.ok(field === "event" || LOG_FIELDS.includes(field), field);
    }
  }
});

test("the logger drops any field that is not on its list", () => {
  const lines = [];
  createLogger((line) => lines.push(line))("probe", { route: "create", ciphertext: "C", id: "I", ip: "203.0.113.7", body: {} });
  assert.deepEqual(lines, ['{"event":"probe","route":"create"}']);
});

test("the kill switch closes intake but leaves stored secrets readable", async () => {
  const app = setup();
  const { body } = await sealed();
  const { id } = await (await app.create(body)).json();
  await app.blobs.set(INTAKE_KEY, "closed");
  const refused = await app.create(body);
  assert.equal(refused.status, 503);
  assert.deepEqual(await refused.json(), { error: "intake_closed" });
  assert.equal((await app.reveal({ id })).status, 200);
  await app.blobs.delete(INTAKE_KEY);
  assert.equal((await app.create(body)).status, 201);
});

test("the sweep deletes what has expired, keeps what has not, and manages the brake", async () => {
  const app = setup();
  const short = await (await app.create((await sealed("a", 3600)).body)).json();
  const long = await (await app.create((await sealed("b", 86400)).body)).json();
  const readNow = await (await app.create((await sealed("c", 3600)).body)).json();
  await app.reveal({ id: readNow.id });
  await app.blobs.set("s/not-an-id", "junk");

  const limits = { maxStoredSecrets: 2 };
  let result = await handleSweep({ ...app.options, limits });
  assert.deepEqual(result, { stored: 2, deleted: 1, skipped: 0, intake: "full" });
  assert.equal((await app.create((await sealed()).body)).status, 503);

  app.state.now = NOW + 3601 * 1000;
  result = await handleSweep({ ...app.options, limits });
  assert.deepEqual(result, { stored: 1, deleted: 2, skipped: 0, intake: "open" });
  assert.deepEqual(app.blobs.keys(), [`s/${long.id}`]);
  assert.equal(app.blobs.keys().includes(`s/${short.id}`), false);

  // The owner's kill switch is never cleared by the sweep.
  await app.blobs.set(INTAKE_KEY, "closed");
  result = await handleSweep({ ...app.options, limits });
  assert.equal(result.intake, "closed");
});

test("the sweep stops deleting at its per-run limit and says so", async () => {
  const app = setup();
  for (let index = 0; index < 5; index += 1) {
    await app.blobs.set(`s/${newId(3600, NOW - 2 * 3600 * 1000)}`, "{}");
  }
  const result = await handleSweep({ ...app.options, limits: { maxDeletesPerRun: 3 } });
  assert.deepEqual(result, { stored: 0, deleted: 3, skipped: 2, intake: "open" });
});
