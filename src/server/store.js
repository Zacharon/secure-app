// Storage logic. `blobs` is a Netlify Blobs store (or anything with the same
// get / set / delete / list methods). Nothing here knows about HTTP.
//
// Keys:
//   s/<id>       the stored record: { v, ciphertext, iv, verifierHash }
//   c/<id>       a claim marker, written when the secret is read
//   meta/closed  the owner's kill switch. Any value closes intake. Only the
//                owner writes it; nothing in this code ever does
//   meta/brake   the automatic brake. Only the sweep writes or deletes it

import { toBase64Url } from "../../public/js/crypto.js";
import { expiryOf, isExpired, isWellFormedId } from "./ids.js";

export const STORE_NAME = "secrets";
export const NON_PRODUCTION_STORE_NAME = "secrets-nonproduction";

/**
 * Which store a deploy may use. Netlify passes every function the deploy
 * context (`context.deploy.context`: "production", "deploy-preview",
 * "branch-deploy", "dev" and others). Only production uses the production
 * store. Anything else, including a missing or unknown context, gets a
 * separate store, so a draft or a preview never runs against real secrets.
 *
 * This does not separate an earlier production deploy, which still reports
 * "production" from its permalink. docs/operations.md covers that.
 */
export function storeNameForContext(deployContext) {
  return deployContext === "production" ? STORE_NAME : NON_PRODUCTION_STORE_NAME;
}
export const SECRET_PREFIX = "s/";
export const CLAIM_PREFIX = "c/";
export const OWNER_SWITCH_KEY = "meta/closed";
export const BRAKE_KEY = "meta/brake";

export const SWEEP_DEFAULTS = Object.freeze({
  // The sweep closes intake when unread secrets plus expired keys it could not
  // yet delete reach this many. It is an hourly threshold, not a hard bound:
  // see docs/operations.md.
  intakeThreshold: 5000,
  // A scheduled function has 30 seconds. Stop deleting well before that.
  maxDeletesPerRun: 400,
});

// A claim marker is kept this long after its id has expired. It must outlast
// any request that could still be running from before the expiry, so it is
// far longer than a function's 60-second limit plus the client's retries.
export const CLAIM_GRACE_SECONDS = 3600;

export function createSecretStore(blobs) {
  return {
    /** "closed" (owner), "full" (automatic brake) or "open". The owner wins. */
    async intake() {
      if ((await blobs.get(OWNER_SWITCH_KEY)) !== null) {
        return "closed";
      }
      return (await blobs.get(BRAKE_KEY)) !== null ? "full" : "open";
    },

    /** Store a new secret. Returns false if the id is already taken. */
    async put(id, record) {
      const { modified } = await blobs.set(SECRET_PREFIX + id, JSON.stringify(record), { onlyIfNew: true });
      return modified;
    },

    /**
     * Read a secret once. Returns the record, or null if it does not exist,
     * has expired, fails `verify`, or has already been claimed.
     *
     * The one-time guarantee is the claim marker. Every reader tries to create
     * `c/<id>` with a create-only write, and only the request whose write
     * created the marker may return the ciphertext. The marker is kept until
     * CLAIM_GRACE_SECONDS after the id's expiry.
     *
     * After winning the claim, the reader reads the ciphertext again, so what
     * it returns is what was stored after its own claim. Expiry is decided
     * once, by the caller's clock (`now`), after the last store call and just
     * before the record is returned: no await separates that check from the
     * return. A marker can only be created a second time after the sweep has
     * removed the first, which is after expiry, so that check refuses such a
     * reader however early it read. It also refuses a reader that stalled in
     * any store call until after the expiry.
     *
     * Every earlier return releases nothing: no record exists, the verifier
     * is wrong (nothing claimed), another request holds the claim, or the
     * claim read back is not ours. None of them needs the clock.
     *
     * @param {object} options
     * @param {(record: object) => boolean} options.verify must return true
     *   before anything is claimed. A wrong answer burns nothing
     * @param {() => number} options.now clock, in milliseconds
     */
    async consume(id, { verify = () => true, now = Date.now, onDeleteError } = {}) {
      const first = await blobs.get(SECRET_PREFIX + id);
      if (first === null || !verify(JSON.parse(first))) {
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
      // Third gate: the ciphertext must still be stored after our claim. A
      // reader that held an old copy across another reader's success fails here.
      const current = await blobs.get(SECRET_PREFIX + id);
      if (current === null) {
        return null;
      }
      try {
        await blobs.delete(SECRET_PREFIX + id);
      } catch (error) {
        // The claim is already ours, so nobody else can read this secret. The
        // ciphertext stays until the sweep removes it. Report it and carry on.
        onDeleteError?.(error);
      }
      // Last gate, and the only expiry decision in this function: after every
      // store call, with nothing awaited between it and the return.
      if (isExpired(id, now())) {
        return null;
      }
      return JSON.parse(current);
    },

    /**
     * Delete expired secrets and old claim markers, then set or clear the
     * automatic brake. Never touches the owner's switch. Reads never depend
     * on this: an expired id is refused before the store is touched.
     */
    async sweep(nowMs, limits = {}) {
      const { intakeThreshold, maxDeletesPerRun } = { ...SWEEP_DEFAULTS, ...limits };
      let stored = 0;
      let deleted = 0;
      let skipped = 0;
      for (const prefix of [SECRET_PREFIX, CLAIM_PREFIX]) {
        // Secrets go at their expiry. Claim markers stay CLAIM_GRACE_SECONDS longer.
        const grace = prefix === CLAIM_PREFIX ? CLAIM_GRACE_SECONDS * 1000 : 0;
        for await (const page of blobs.list({ prefix, paginate: true })) {
          for (const { key } of page.blobs) {
            const id = key.slice(prefix.length);
            const keep = isWellFormedId(id) && expiryOf(id) * 1000 + grace > nowMs;
            if (keep) {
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
      // The brake counts what is still in the store after this run: unexpired
      // secret records, plus expired keys this run had no time to delete. Counting
      // only unread secrets let short-lived junk pile up faster than the
      // sweep removes it while intake stayed open.
      const load = stored + skipped;
      // The sweep reads and writes only its own key, so an owner closing
      // intake while a sweep runs cannot be undone by it.
      const braked = (await blobs.get(BRAKE_KEY)) !== null;
      if (!braked && load >= intakeThreshold) {
        await blobs.set(BRAKE_KEY, "full");
      } else if (braked && load < intakeThreshold) {
        await blobs.delete(BRAKE_KEY);
      }
      return { stored, deleted, skipped, intake: await this.intake() };
    },
  };
}
