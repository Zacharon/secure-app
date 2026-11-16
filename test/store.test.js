// The storage logic, run twice with the same assertions:
//   1. on the in-memory store
//   2. on the real @netlify/blobs client talking to the BlobsServer that ships
//      in the same package (Netlify's local store, on a free port, started and
//      stopped by this file)
//
// What this does and does not show is written up in docs/threat-model.md.
// In short: the client calls and the read-then-read-again behaviour are
// exercised against real platform code; atomicity under simultaneous readers
// is asserted only on the in-memory store, because the local BlobsServer does
// not make create-only writes atomic.

import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import { getStore } from "@netlify/blobs";
import { BlobsServer } from "@netlify/blobs/server";

import { encryptSecret } from "../public/js/crypto.js";
import { newId } from "../src/server/ids.js";
import { MemoryBlobs } from "../src/server/memory-blobs.js";
import {
  BRAKE_KEY,
  CLAIM_GRACE_SECONDS,
  CLAIM_PREFIX,
  OWNER_SWITCH_KEY,
  SECRET_PREFIX,
  STORE_NAME,
  createSecretStore,
} from "../src/server/store.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const NOW = Date.UTC(2026, 0, 15, 12, 0, 0);
// The store checks expiry against a clock, so every read uses the fixed one.
const at = { now: () => NOW };

async function record() {
  const { ciphertext, iv } = await encryptSecret("store contract, synthetic");
  return { v: 1, ciphertext, iv };
}

function contract(name, getBlobs) {
  describe(name, () => {
    test("put then consume returns the record once", async () => {
      const store = createSecretStore(getBlobs());
      const id = newId(3600, NOW);
      const stored = await record();
      assert.equal(await store.put(id, stored), true);
      assert.deepEqual(await store.consume(id, at), stored);
      assert.equal(await store.consume(id, at), null);
      assert.equal(await store.consume(id, at), null);
    });

    test("after a read the ciphertext is deleted and a claim marker remains", async () => {
      const blobs = getBlobs();
      const store = createSecretStore(blobs);
      const id = newId(3600, NOW);
      await store.put(id, await record());
      await store.consume(id, at);
      assert.equal(await blobs.get(SECRET_PREFIX + id), null);
      assert.notEqual(await blobs.get(CLAIM_PREFIX + id), null);
    });

    test("an id that was never stored returns null and leaves no marker behind", async () => {
      const blobs = getBlobs();
      const store = createSecretStore(blobs);
      const id = newId(3600, NOW);
      assert.equal(await store.consume(id, at), null);
      assert.equal(await blobs.get(CLAIM_PREFIX + id), null);
    });

    test("put never overwrites an existing id", async () => {
      const store = createSecretStore(getBlobs());
      const id = newId(3600, NOW);
      const first = await record();
      assert.equal(await store.put(id, first), true);
      assert.equal(await store.put(id, await record()), false);
      assert.deepEqual(await store.consume(id, at), first);
    });

    test("a claim written by someone else blocks the read", async () => {
      const blobs = getBlobs();
      const store = createSecretStore(blobs);
      const id = newId(3600, NOW);
      await store.put(id, await record());
      await blobs.set(CLAIM_PREFIX + id, "another request");
      assert.equal(await store.consume(id, at), null);
    });

    test("the read still succeeds if deleting the ciphertext fails, and the failure is reported", async () => {
      const blobs = getBlobs();
      const failing = {
        get: (...args) => blobs.get(...args),
        set: (...args) => blobs.set(...args),
        delete: async () => {
          throw new Error("delete unavailable");
        },
      };
      const store = createSecretStore(failing);
      const id = newId(3600, NOW);
      const stored = await record();
      await store.put(id, stored);
      const errors = [];
      assert.deepEqual(await store.consume(id, { ...at, onDeleteError: (error) => errors.push(error.message) }), stored);
      assert.deepEqual(errors, ["delete unavailable"]);
      // The claim still stands, so the leftover ciphertext cannot be read again.
      assert.equal(await createSecretStore(blobs).consume(id, at), null);
    });

    test("sweep removes expired entries and reports what is left", async () => {
      const blobs = getBlobs();
      const store = createSecretStore(blobs);
      // Expired long enough ago that its claim marker is past the grace period too.
      const expired = newId(3600, NOW - (2 * 3600 + CLAIM_GRACE_SECONDS) * 1000);
      const live = newId(3600, NOW);
      await store.put(expired, await record());
      await store.put(live, await record());
      await blobs.set(CLAIM_PREFIX + expired, "x");
      const result = await store.sweep(NOW);
      assert.equal(result.deleted, 2);
      assert.equal(result.stored >= 1, true);
      assert.equal(await blobs.get(SECRET_PREFIX + expired), null);
      assert.equal(await blobs.get(CLAIM_PREFIX + expired), null);
      assert.notEqual(await blobs.get(SECRET_PREFIX + live), null);
    });

    test("sweep keeps a claim marker until its grace period after expiry has passed", async () => {
      const blobs = getBlobs();
      const store = createSecretStore(blobs);
      const id = newId(3600, NOW);
      await blobs.set(CLAIM_PREFIX + id, "claimed");
      await store.sweep(NOW + 3601 * 1000);
      assert.notEqual(await blobs.get(CLAIM_PREFIX + id), null, "kept just after expiry");
      await store.sweep(NOW + (3600 + CLAIM_GRACE_SECONDS + 1) * 1000);
      assert.equal(await blobs.get(CLAIM_PREFIX + id), null, "removed after the grace period");
    });

    test("a reader whose verify check fails claims nothing", async () => {
      const blobs = getBlobs();
      const store = createSecretStore(blobs);
      const id = newId(3600, NOW);
      const stored = await record();
      await store.put(id, stored);
      assert.equal(await store.consume(id, { verify: () => false, now: () => NOW }), null);
      assert.equal(await blobs.get(CLAIM_PREFIX + id), null);
      assert.deepEqual(await store.consume(id, { verify: () => true, now: () => NOW }), stored);
    });

    test("a claim won after the id has expired returns nothing", async () => {
      const blobs = getBlobs();
      const store = createSecretStore(blobs);
      const id = newId(3600, NOW);
      await store.put(id, await record());
      assert.equal(await store.consume(id, { now: () => NOW + 3600 * 1000 }), null);
    });

    test("intake: the owner's switch wins over the brake, and any value closes", async () => {
      const blobs = getBlobs();
      const store = createSecretStore(blobs);
      await blobs.delete(OWNER_SWITCH_KEY);
      await blobs.delete(BRAKE_KEY);
      assert.equal(await store.intake(), "open");
      await blobs.set(BRAKE_KEY, "full");
      assert.equal(await store.intake(), "full");
      await blobs.set(OWNER_SWITCH_KEY, "anything at all");
      assert.equal(await store.intake(), "closed");
      await blobs.delete(BRAKE_KEY);
      assert.equal(await store.intake(), "closed");
      await blobs.delete(OWNER_SWITCH_KEY);
      assert.equal(await store.intake(), "open");
    });
  });
}

contract("in-memory store", () => new MemoryBlobs());

describe("real @netlify/blobs client against its local BlobsServer", () => {
  let server;
  let directory;
  let blobs;

  before(async () => {
    await mkdir(path.join(ROOT, ".tmp"), { recursive: true });
    directory = await mkdtemp(path.join(ROOT, ".tmp", "store-test-"));
    const token = "store-test-token";
    server = new BlobsServer({ directory, token, logger: () => {} });
    const { address } = await server.start();
    blobs = getStore({
      name: STORE_NAME,
      edgeURL: address,
      uncachedEdgeURL: address,
      siteID: "store-test-site",
      token,
      consistency: "strong",
    });
  });

  after(async () => {
    await server.stop();
    await rm(directory, { recursive: true, force: true });
  });

  contract("contract", () => blobs);

  test("create-only writes report modified true, then false", async () => {
    const key = `probe/${newId(3600, NOW)}`;
    assert.equal((await blobs.set(key, "first", { onlyIfNew: true })).modified, true);
    assert.equal((await blobs.set(key, "second", { onlyIfNew: true })).modified, false);
    assert.equal(await blobs.get(key), "first");
  });
});

test("in-memory store: of many simultaneous consumers exactly one wins", async () => {
  const store = createSecretStore(new MemoryBlobs());
  const id = newId(3600, NOW);
  await store.put(id, await record());
  const results = await Promise.all(Array.from({ length: 50 }, () => store.consume(id, at)));
  assert.equal(results.filter((result) => result !== null).length, 1);
});
