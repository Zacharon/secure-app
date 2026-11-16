// Storage logic. `blobs` is a Netlify Blobs store (or anything with the same
// get / set / delete / list methods). Nothing here knows about HTTP.
//
// Keys:
//   s/<id>       the stored record: { v, ciphertext, iv }
//   c/<id>       a claim marker, written when the secret is read
//   meta/intake  absent = open, "closed" = owner kill switch, "full" = brake

import { toBase64Url } from "../../public/js/crypto.js";
import { isExpired, isWellFormedId } from "./ids.js";

export const STORE_NAME = "secrets";
export const SECRET_PREFIX = "s/";
export const CLAIM_PREFIX = "c/";
export const INTAKE_KEY = "meta/intake";

export const SWEEP_DEFAULTS = Object.freeze({
  // New secrets are refused while this many unread secrets are stored.
  maxStoredSecrets: 5000,
  // A scheduled function has 30 seconds. Stop deleting well before that.
  maxDeletesPerRun: 400,
});

export function createSecretStore(blobs) {
  return {
    /** "open", "closed" or "full". */
    async intake() {
      const value = await blobs.get(INTAKE_KEY);
      return value === "closed" || value === "full" ? value : "open";
    },

    /** Store a new secret. Returns false if the id is already taken. */
    async put(id, record) {
      const { modified } = await blobs.set(SECRET_PREFIX + id, JSON.stringify(record), { onlyIfNew: true });
      return modified;
    },

    /**
     * Read a secret once. Returns the record, or null if it does not exist or
     * has already been claimed.
     *
     * The one-time guarantee is the claim marker. Every reader tries to create
     * `c/<id>` with a create-only write, and only the request whose write
     * created the marker may return the ciphertext. The marker outlives the
     * secret (the sweep removes it after the id expires), so a request that
     * read the ciphertext before it was deleted still loses the claim.
     */
    async consume(id, { onDeleteError } = {}) {
      const stored = await blobs.get(SECRET_PREFIX + id);
      if (stored === null) {
        return null;
      }
      const nonce = toBase64Url(globalThis.crypto.getRandomValues(new Uint8Array(16)));
      const { modified } = await blobs.set(CLAIM_PREFIX + id, nonce, { onlyIfNew: true });
      if (!modified) {
        return null;
      }
      // Second gate, in case the store's create-only write is weaker than
      // documented: read the marker back and go on only if it holds this
      // request's nonce. See docs/threat-model.md, "The one-time read".
      if ((await blobs.get(CLAIM_PREFIX + id)) !== nonce) {
        return null;
      }
      try {
        await blobs.delete(SECRET_PREFIX + id);
      } catch (error) {
        // The claim is already ours, so nobody else can read this secret. The
        // ciphertext stays until the sweep removes it. Report it and carry on.
        onDeleteError?.(error);
      }
      return JSON.parse(stored);
    },

    /**
     * Delete expired secrets and claim markers, then set or clear the intake
     * brake. Reads never depend on this: an expired id is refused before the
     * store is touched.
     */
    async sweep(nowMs, limits = {}) {
      const { maxStoredSecrets, maxDeletesPerRun } = { ...SWEEP_DEFAULTS, ...limits };
      let stored = 0;
      let deleted = 0;
      let skipped = 0;
      for (const prefix of [SECRET_PREFIX, CLAIM_PREFIX]) {
        for await (const page of blobs.list({ prefix, paginate: true })) {
          for (const { key } of page.blobs) {
            const id = key.slice(prefix.length);
            if (isWellFormedId(id) && !isExpired(id, nowMs)) {
              stored += prefix === SECRET_PREFIX ? 1 : 0;
            } else if (deleted < maxDeletesPerRun) {
              await blobs.delete(key);
              deleted += 1;
            } else {
              skipped += 1;
            }
          }
        }
      }
      let intake = await this.intake();
      if (intake === "open" && stored >= maxStoredSecrets) {
        await blobs.set(INTAKE_KEY, "full");
        intake = "full";
      } else if (intake === "full" && stored < maxStoredSecrets) {
        await blobs.delete(INTAKE_KEY);
        intake = "open";
      }
      return { stored, deleted, skipped, intake };
    },
  };
}
