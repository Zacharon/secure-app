// Limits shared by the browser code and the server functions.
// The browser loads this file directly. The functions import the same file,
// so the two sides cannot drift apart.

const MAX_PLAINTEXT_BYTES = 4096;
const LENGTH_PREFIX_BYTES = 2;
const GCM_TAG_BYTES = 16;
const IV_BYTES = 12;
const KEY_BYTES = 32;
const ID_RANDOM_BYTES = 16;
const VERIFIER_BYTES = 32;

/** Length of the unpadded base64url encoding of `byteLength` bytes. */
export function base64UrlLength(byteLength) {
  return Math.ceil((byteLength * 4) / 3);
}

// Every plaintext is padded to the same size before encryption, so every
// ciphertext has the same length and the server learns nothing about how long
// the secret is.
const PADDED_BYTES = LENGTH_PREFIX_BYTES + MAX_PLAINTEXT_BYTES;
const CIPHERTEXT_BYTES = PADDED_BYTES + GCM_TAG_BYTES;

export const LIMITS = Object.freeze({
  version: 1,
  maxPlaintextBytes: MAX_PLAINTEXT_BYTES,
  lengthPrefixBytes: LENGTH_PREFIX_BYTES,
  paddedBytes: PADDED_BYTES,
  ciphertextBytes: CIPHERTEXT_BYTES,
  ciphertextChars: base64UrlLength(CIPHERTEXT_BYTES),
  ivBytes: IV_BYTES,
  ivChars: base64UrlLength(IV_BYTES),
  keyBytes: KEY_BYTES,
  keyChars: base64UrlLength(KEY_BYTES),
  idRandomBytes: ID_RANDOM_BYTES,
  idRandomChars: base64UrlLength(ID_RANDOM_BYTES),
  // Allowed lifetimes for an unread secret, in seconds: 1 hour, 1 day, 7 days.
  ttlSeconds: Object.freeze([3600, 86400, 604800]),
  defaultTtlSeconds: 86400,
  maxTtlSeconds: 604800,
  // Largest request body either endpoint accepts.
  maxCreateBodyBytes: 8192,
  maxRevealBodyBytes: 256,
  // Additional authenticated data. Binds every ciphertext to this format.
  aad: "read-once/v1",
  // The redemption verifier: 32 bytes derived from the key with HKDF under
  // this label. The server stores only its SHA-256 and asks for the verifier
  // itself before it releases a secret, so an id alone cannot burn one.
  verifierBytes: VERIFIER_BYTES,
  verifierChars: base64UrlLength(VERIFIER_BYTES),
  verifierInfo: "read-once/v1 redeem",
});

// An id is "<expiry>.<random>": the expiry time in whole seconds, written in
// base 36, then 16 random bytes in base64url. The server issues it.
export const ID_PATTERN = /^[0-9a-z]{6,8}\.[A-Za-z0-9_-]{22}$/;

// The link fragment is "<id>.<key>". It never leaves the browser.
export const FRAGMENT_PATTERN = /^([0-9a-z]{6,8}\.[A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/;

export const BASE64URL_PATTERN = /^[A-Za-z0-9_-]*$/;

export function isBase64UrlOfLength(value, length) {
  return typeof value === "string" && value.length === length && BASE64URL_PATTERN.test(value);
}
