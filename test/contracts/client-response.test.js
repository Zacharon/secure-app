// Run separately with node --test test/contracts/client-response.test.js.
// The transport is in-process and all note text is invented for this check.
import assert from "node:assert/strict";
import { test } from "node:test";

import { ApiError, createSecret, revealSecret } from "../../public/js/api.js";
import { decryptSecret, encryptSecret, redemptionProof } from "../../public/js/crypto.js";
import { LIMITS } from "../../public/js/limits.js";
import { handleCreate, handleReveal } from "../../src/server/handlers.js";
import { MemoryBlobs } from "../../src/server/memory-blobs.js";
import { OWNER_SWITCH_KEY, createSecretStore } from "../../src/server/store.js";

const note = "Fictional meeting reminder";
const now = () => Date.UTC(2026, 10, 28);

function backend() {
  const blobs = new MemoryBlobs();
  const options = { store: createSecretStore(blobs), now, log: () => {} };
  const handlers = { "/api/secrets": handleCreate, "/api/secrets/reveal": handleReveal };
  return {
    blobs,
    fetchImpl: (path, init) => handlers[path](new Request(new URL(path, "https://burn-note.test"), init), options),
  };
}

async function sealedNote() {
  const { ciphertext, iv, key } = await encryptSecret(note);
  const { verifier, verifierHash } = await redemptionProof(key);
  return { key, verifier, createBody: { v: LIMITS.version, ciphertext, iv, ttl: 3600, verifierHash } };
}

function isApiError(code, status) {
  return (error) => error instanceof ApiError && error.code === code && error.status === status;
}

test("a normally created note reveals once with the original text", async () => {
  const { fetchImpl, blobs } = backend();
  const { key, verifier, createBody } = await sealedNote();
  const { id, expiresAt } = await createSecret(createBody, fetchImpl);
  const stored = JSON.parse(await blobs.get(`s/${id}`));
  assert.deepEqual(Object.keys(stored).sort(), ["ciphertext", "iv", "v", "verifierHash"]);
  assert.equal(expiresAt, now() / 1000 + 3600);
  const encrypted = await revealSecret(id, verifier, fetchImpl);
  assert.equal(await decryptSecret(encrypted, key), note);
  await assert.rejects(revealSecret(id, verifier, fetchImpl), isApiError("not_found", 404));
});

test("a lost create response leaves storage unconfirmed without retrying", async () => {
  const { fetchImpl, blobs } = backend();
  const { createBody } = await sealedNote();
  let calls = 0;
  await assert.rejects(createSecret(createBody, async (path, init) => {
    calls += 1;
    const response = await fetchImpl(path, init);
    assert.equal(response.status, 201);
    throw new Error("Synthetic connection interruption");
  }), isApiError("network", 0));
  assert.equal(calls, 1);
  assert.equal(blobs.keys().length, 1);
});

test("an incomplete create reply cannot supply a share link", async () => {
  const { createBody } = await sealedNote();
  const reply = () => Response.json({ expiresAt: now() / 1000 + 3600 }, { status: 201 });
  await assert.rejects(createSecret(createBody, reply), isApiError("unexpected", 201));
});

test("an incomplete reveal reply leaves delivery unconfirmed without retrying", async () => {
  const { fetchImpl } = backend();
  const { verifier, createBody } = await sealedNote();
  const { id } = await createSecret(createBody, fetchImpl);
  let calls = 0;
  await assert.rejects(revealSecret(id, verifier, async (path, init) => {
    calls += 1;
    const response = await fetchImpl(path, init);
    assert.equal(response.status, 200);
    return Response.json({ v: LIMITS.version }, { status: 200 });
  }), isApiError("unexpected", 200));
  assert.equal(calls, 1);
  await assert.rejects(revealSecret(id, verifier, fetchImpl), isApiError("not_found", 404));
});

test("service errors use fixed codes without keeping response text", async () => {
  const { createBody } = await sealedNote();
  const { blobs, fetchImpl } = backend();
  await blobs.set(OWNER_SWITCH_KEY, "closed");
  const rateLimited = () => new Response("Traffic limit reached", { status: 429 });
  const plannedOutage = () => Response.json({ error: "Fictional service interruption" }, { status: 503 });
  await assert.rejects(createSecret(createBody, fetchImpl), isApiError("intake_closed", 503));
  await assert.rejects(createSecret(createBody, rateLimited), isApiError("rate_limited", 429));
  await assert.rejects(createSecret(createBody, plannedOutage), isApiError("unexpected", 503));
});
