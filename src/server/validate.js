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

/**
 * A create request is { v, ciphertext, iv, ttl }. The ciphertext must be
 * exactly the one fixed length the client produces, so the endpoint cannot
 * store arbitrary amounts of data and cannot be told how long a secret is.
 */
export function validateCreate(body) {
  assertExactKeys(body, ["ciphertext", "iv", "ttl", "v"]);
  const valid =
    body.v === LIMITS.version &&
    isBase64UrlOfLength(body.ciphertext, LIMITS.ciphertextChars) &&
    isBase64UrlOfLength(body.iv, LIMITS.ivChars) &&
    LIMITS.ttlSeconds.includes(body.ttl);
  if (!valid) {
    throw new RequestError("invalid_request");
  }
  return { v: body.v, ciphertext: body.ciphertext, iv: body.iv, ttl: body.ttl };
}

/** A reveal request is { id }. */
export function validateReveal(body) {
  assertExactKeys(body, ["id"]);
  if (!isWellFormedId(body.id)) {
    throw new RequestError("invalid_request");
  }
  return { id: body.id };
}
