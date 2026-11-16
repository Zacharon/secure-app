// Request validation. The server accepts exactly one shape per endpoint and
// refuses everything else, including extra fields.

import { BASE64URL_PATTERN, LIMITS } from "../../public/js/limits.js";
import { RequestError } from "./http.js";
import { isWellFormedId } from "./ids.js";

function assertExactKeys(body, keys) {
  const isPlainObject = typeof body === "object" && body !== null && !Array.isArray(body);
  if (!isPlainObject) {
    throw new RequestError("invalid_request");
  }
  const actual = Object.keys(body).sort();
  if (actual.length !== keys.length || actual.some((key, index) => key !== keys[index])) {
    throw new RequestError("invalid_request");
  }
}

function isBase64UrlOfLength(value, length) {
  return typeof value === "string" && value.length === length && BASE64URL_PATTERN.test(value);
}

// SHA-256 output and the verifier are both 32 bytes, 43 base64url characters.
const HASH_CHARS = LIMITS.verifierChars;

/**
 * A create request is { v, ciphertext, iv, ttl, verifierHash }. The
 * ciphertext must be exactly the one fixed length the client produces, so the
 * endpoint cannot store arbitrary amounts of data and cannot be told how long
 * a secret is.
 */
export function validateCreate(body) {
  assertExactKeys(body, ["ciphertext", "iv", "ttl", "v", "verifierHash"]);
  const valid =
    body.v === LIMITS.version &&
    isBase64UrlOfLength(body.ciphertext, LIMITS.ciphertextChars) &&
    isBase64UrlOfLength(body.iv, LIMITS.ivChars) &&
    isBase64UrlOfLength(body.verifierHash, HASH_CHARS) &&
    LIMITS.ttlSeconds.includes(body.ttl);
  if (!valid) {
    throw new RequestError("invalid_request");
  }
  return { v: body.v, ciphertext: body.ciphertext, iv: body.iv, ttl: body.ttl, verifierHash: body.verifierHash };
}

/** A reveal request is { id, verifier }. */
export function validateReveal(body) {
  assertExactKeys(body, ["id", "verifier"]);
  if (!isWellFormedId(body.id) || !isBase64UrlOfLength(body.verifier, LIMITS.verifierChars)) {
    throw new RequestError("invalid_request");
  }
  return { id: body.id, verifier: body.verifier };
}
