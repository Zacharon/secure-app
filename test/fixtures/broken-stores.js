// NEGATIVE-CONTROL FIXTURES. Deliberately wrong versions of `consume` from
// src/server/store.js. The tests must catch each one. Nothing in the app
// imports this file.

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
