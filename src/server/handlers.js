// The API. Each handler takes a web-standard Request and returns a Response,
// which is the signature Netlify Functions use. Dependencies (store, clock,
// logger) are passed in so the same code runs in tests.

import { createHash, timingSafeEqual } from "node:crypto";

import { LIMITS } from "../../public/js/limits.js";
import { RequestError, assertApiRequest, errorResponse, jsonResponse, readJsonBody } from "./http.js";
import { expiryOf, isLive, newId } from "./ids.js";
import { createLogger, idTag } from "./log.js";
import { validateCreate, validateReveal } from "./validate.js";

const defaultLog = createLogger();

/**
 * True if SHA-256(verifier) equals the hash stored with the secret. Both are
 * compared as 32-byte buffers in constant time.
 */
export function verifierMatches(verifier, storedHash) {
  // The browser hashed the verifier's 32 bytes, so hash the decoded bytes too.
  const presented = createHash("sha256").update(Buffer.from(verifier, "base64url")).digest();
  const expected = typeof storedHash === "string" ? Buffer.from(storedHash, "base64url") : Buffer.alloc(0);
  return expected.length === presented.length && timingSafeEqual(presented, expected);
}

function fail(route, error, log) {
  if (error instanceof RequestError) {
    log("request_refused", { route, code: error.code });
    return errorResponse(error.code);
  }
  // Unexpected failure. Log the error class only: a message could carry
  // request data. The client gets a fixed body.
  log("request_failed", { route, code: "internal", errorName: error?.name ?? "unknown" });
  return errorResponse("internal");
}

/** POST /api/secrets  { v, ciphertext, iv, ttl, verifierHash }  ->  201 { id, expiresAt } */
export async function handleCreate(request, { store, now = Date.now, log = defaultLog }) {
  const route = "create";
  try {
    assertApiRequest(request);
    const { ttl, ...record } = validateCreate(await readJsonBody(request, LIMITS.maxCreateBodyBytes));
    if ((await store.intake()) !== "open") {
      throw new RequestError("intake_closed");
    }
    let id = newId(ttl, now());
    if (!(await store.put(id, record))) {
      // A 128-bit collision. Not expected to happen; try once more, then fail.
      id = newId(ttl, now());
      if (!(await store.put(id, record))) {
        throw new Error("id collision");
      }
    }
    log("secret_created", { route, status: 201, idTag: idTag(id), ttl });
    return jsonResponse(201, { id, expiresAt: expiryOf(id) });
  } catch (error) {
    return fail(route, error, log);
  }
}

/**
 * POST /api/secrets/reveal  { id, verifier }  ->  200 { v, ciphertext, iv }
 *
 * The verifier is derived from the key in the link (public/js/crypto.js,
 * redemptionProof). Without it nothing is claimed, so knowing an id is not
 * enough to burn a secret.
 *
 * The answer for "never existed", "expired", "already read" and "wrong
 * verifier" is the same 404, so the endpoint does not confirm which ids were
 * once real.
 */
export async function handleReveal(request, { store, now = Date.now, log = defaultLog }) {
  const route = "reveal";
  try {
    assertApiRequest(request);
    const { id, verifier } = validateReveal(await readJsonBody(request, LIMITS.maxRevealBodyBytes));
    if (!isLive(id, now())) {
      throw new RequestError("not_found");
    }
    const record = await store.consume(id, {
      verify: (stored) => verifierMatches(verifier, stored.verifierHash),
      now,
      onDeleteError: (error) => log("delete_failed", { route, idTag: idTag(id), errorName: error?.name ?? "unknown" }),
    });
    if (record === null) {
      throw new RequestError("not_found");
    }
    log("secret_revealed", { route, status: 200, idTag: idTag(id) });
    return jsonResponse(200, { v: record.v, ciphertext: record.ciphertext, iv: record.iv });
  } catch (error) {
    return fail(route, error, log);
  }
}

/** Scheduled. Deletes what has expired and reports how much is stored. */
export async function handleSweep({ store, now = Date.now, log = defaultLog, limits }) {
  try {
    const result = await store.sweep(now(), limits);
    log("sweep_done", { route: "sweep", ...result });
    return result;
  } catch (error) {
    log("sweep_failed", { route: "sweep", errorName: error?.name ?? "unknown" });
    throw error;
  }
}
