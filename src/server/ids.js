// Secret ids. An id is "<expiry>.<random>": the expiry time in whole seconds,
// base 36, then 16 bytes from the platform CSPRNG in base64url.
//
// Putting the expiry in the id means an expired or impossible id is refused
// without touching the store. Changing the expiry part of a real id only
// produces a different key, which matches nothing.

import { toBase64Url } from "../../public/js/crypto.js";
import { ID_PATTERN, LIMITS } from "../../public/js/limits.js";

export function newId(ttlSeconds, nowMs, cryptoImpl = globalThis.crypto) {
  const expiry = Math.floor(nowMs / 1000) + ttlSeconds;
  const random = cryptoImpl.getRandomValues(new Uint8Array(LIMITS.idRandomBytes));
  return `${expiry.toString(36)}.${toBase64Url(random)}`;
}

export function isWellFormedId(id) {
  return typeof id === "string" && ID_PATTERN.test(id);
}

/** Expiry time of an id, in whole seconds since the epoch. */
export function expiryOf(id) {
  return Number.parseInt(id.slice(0, id.indexOf(".")), 36);
}

export function isExpired(id, nowMs) {
  return expiryOf(id) * 1000 <= nowMs;
}

/** True if the server could have issued this id and it has not expired. */
export function isLive(id, nowMs) {
  const expiryMs = expiryOf(id) * 1000;
  return expiryMs > nowMs && expiryMs <= nowMs + LIMITS.maxTtlSeconds * 1000;
}
