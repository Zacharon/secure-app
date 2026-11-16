// Application logging. Deny by default: only the fields named here can be
// written, so a ciphertext, a full id or a request header cannot reach the
// log through a careless call.

import { createHash } from "node:crypto";

export const LOG_FIELDS = Object.freeze([
  "route",
  "status",
  "code",
  "idTag",
  "ttl",
  "errorName",
  "stored",
  "deleted",
  "skipped",
  "intake",
]);

/**
 * A short tag that lets one secret's create and reveal events be matched up.
 * It is the first 8 hex characters of SHA-256(id), so it cannot be turned back
 * into the id and cannot be used to request the secret.
 */
export function idTag(id) {
  return createHash("sha256").update(id).digest("hex").slice(0, 8);
}

export function createLogger(sink = (line) => console.log(line)) {
  return function log(event, fields = {}) {
    const entry = { event: String(event) };
    for (const name of LOG_FIELDS) {
      if (fields[name] !== undefined) {
        entry[name] = fields[name];
      }
    }
    sink(JSON.stringify(entry));
  };
}
