// NEGATIVE-CONTROL FIXTURES. Deliberately wrong versions of `consume` from
// src/server/store.js. The tests must catch each one. Nothing in the app
// imports this file.

import { expiryOf } from "../../src/server/ids.js";
import { createSecretStore } from "../../src/server/store.js";

const SECRET_PREFIX = "s/";
const CLAIM_PREFIX = "c/";

/** Never deletes: the same link works again and again. */
export function createReplayStore(blobs) {
  return {
    ...createSecretStore(blobs),
    async consume(id) {
      const stored = await blobs.get(SECRET_PREFIX + id);
      return stored === null ? null : JSON.parse(stored);
    },
  };
}

/**
 * Reads, then deletes, with no claim. Correct for one reader at a time, wrong
 * for two at once: both read before either deletes.
 */
export function createReadThenDeleteStore(blobs) {
  return {
    ...createSecretStore(blobs),
    async consume(id) {
      const stored = await blobs.get(SECRET_PREFIX + id);
      if (stored === null) {
        return null;
      }
      await blobs.delete(SECRET_PREFIX + id);
      return JSON.parse(stored);
    },
  };
}

/**
 * The consume from before the cross-vendor review: claim, read back, delete,
 * with no second look at expiry or at the ciphertext. A reader that held the
 * ciphertext while another reader won, the id expired and the sweep removed
 * the claim, can then claim again and return it.
 */
export function createNoRecheckStore(blobs) {
  return {
    ...createSecretStore(blobs),
    async consume(id) {
      const stored = await blobs.get(SECRET_PREFIX + id);
      if (stored === null) {
        return null;
      }
      const nonce = globalThis.crypto.randomUUID();
      const { modified } = await blobs.set(CLAIM_PREFIX + id, nonce, { onlyIfNew: true });
      if (!modified || (await blobs.get(CLAIM_PREFIX + id)) !== nonce) {
        return null;
      }
      await blobs.delete(SECRET_PREFIX + id);
      return JSON.parse(stored);
    },
  };
}

/**
 * The round-2 order: expiry checked after the claim but before the second
 * read of the ciphertext. A reader that stalls inside that read until after
 * the expiry still returns the secret.
 */
export function createExpiryBeforeReadStore(blobs, { now }) {
  return {
    ...createSecretStore(blobs),
    async consume(id) {
      if ((await blobs.get(SECRET_PREFIX + id)) === null) {
        return null;
      }
      const nonce = globalThis.crypto.randomUUID();
      const { modified } = await blobs.set(CLAIM_PREFIX + id, nonce, { onlyIfNew: true });
      if (!modified || (await blobs.get(CLAIM_PREFIX + id)) !== nonce) {
        return null;
      }
      if (expiryOf(id) * 1000 <= now()) {
        return null;
      }
      const current = await blobs.get(SECRET_PREFIX + id);
      if (current === null) {
        return null;
      }
      await blobs.delete(SECRET_PREFIX + id);
      return JSON.parse(current);
    },
  };
}

/** Ignores the redemption verifier: anyone who knows an id can burn the secret. */
export function createNoVerifierStore(blobs) {
  const real = createSecretStore(blobs);
  return { ...real, consume: (id, options = {}) => real.consume(id, { ...options, verify: () => true }) };
}

/**
 * Claims with a create-only write but does not read the claim back. Correct
 * when the store's create-only write is atomic. Used by scripts/race-probe.mjs
 * to show what the read-back in the real store adds on a store where it is not.
 */
export function createClaimOnlyStore(blobs) {
  return {
    ...createSecretStore(blobs),
    async consume(id) {
      const stored = await blobs.get(SECRET_PREFIX + id);
      if (stored === null) {
        return null;
      }
      const { modified } = await blobs.set(CLAIM_PREFIX + id, "1", { onlyIfNew: true });
      if (!modified) {
        return null;
      }
      await blobs.delete(SECRET_PREFIX + id);
      return JSON.parse(stored);
    },
  };
}
