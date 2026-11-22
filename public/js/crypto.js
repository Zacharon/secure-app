// Client-side encryption. Runs in the browser and, unchanged, in the Node
// tests, because both expose the same Web Crypto API.
//
// AES-256-GCM, a fresh random key and IV per secret. The key is exported once
// so it can be placed in the link fragment. The server is never given it.

import { BASE64URL_PATTERN, FRAGMENT_PATTERN, LIMITS } from "./limits.js";

export class SecretTooLargeError extends Error {
  constructor(byteLength) {
    super(`Secret is ${byteLength} bytes; the limit is ${LIMITS.maxPlaintextBytes}.`);
    this.name = "SecretTooLargeError";
    this.byteLength = byteLength;
  }
}

export class DecryptError extends Error {
  constructor(reason) {
    super(`Could not decrypt: ${reason}`);
    this.name = "DecryptError";
  }
}

const encoder = new TextEncoder();

export function utf8ByteLength(text) {
  return encoder.encode(text).length;
}

export function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function fromBase64Url(text) {
  if (typeof text !== "string" || !BASE64URL_PATTERN.test(text) || text.length % 4 === 1) {
    throw new DecryptError("value is not base64url");
  }
  const binary = atob(text.replaceAll("-", "+").replaceAll("_", "/"));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Length-prefix the plaintext and zero-fill it to the fixed padded size. */
export function pad(plainBytes) {
  if (plainBytes.length > LIMITS.maxPlaintextBytes) {
    throw new SecretTooLargeError(plainBytes.length);
  }
  const padded = new Uint8Array(LIMITS.paddedBytes);
  padded[0] = plainBytes.length >> 8;
  padded[1] = plainBytes.length & 0xff;
  padded.set(plainBytes, LIMITS.lengthPrefixBytes);
  return padded;
}

export function unpad(padded) {
  if (padded.length !== LIMITS.paddedBytes) {
    throw new DecryptError("unexpected plaintext size");
  }
  const length = (padded[0] << 8) | padded[1];
  if (length > LIMITS.maxPlaintextBytes) {
    throw new DecryptError("invalid length prefix");
  }
  return padded.slice(LIMITS.lengthPrefixBytes, LIMITS.lengthPrefixBytes + length);
}

function algorithm(iv) {
  return { name: "AES-GCM", iv, additionalData: encoder.encode(LIMITS.aad), tagLength: 128 };
}

/**
 * Encrypt a text secret.
 * @returns {Promise<{ciphertext: string, iv: string, key: string}>} base64url strings.
 *   `ciphertext` and `iv` go to the server. `key` goes only into the link fragment.
 */
export async function encryptSecret(plaintext, cryptoImpl = globalThis.crypto) {
  const padded = pad(encoder.encode(plaintext));
  const key = await cryptoImpl.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const iv = cryptoImpl.getRandomValues(new Uint8Array(LIMITS.ivBytes));
  const ciphertext = new Uint8Array(await cryptoImpl.subtle.encrypt(algorithm(iv), key, padded));
  const rawKey = new Uint8Array(await cryptoImpl.subtle.exportKey("raw", key));
  return { ciphertext: toBase64Url(ciphertext), iv: toBase64Url(iv), key: toBase64Url(rawKey) };
}

/**
 * Decrypt a secret. Throws DecryptError if the key is wrong or if the
 * ciphertext or IV were altered, because AES-GCM authenticates both.
 */
export async function decryptSecret({ ciphertext, iv }, keyText, cryptoImpl = globalThis.crypto) {
  const rawKey = fromBase64Url(keyText);
  const ivBytes = fromBase64Url(iv);
  const cipherBytes = fromBase64Url(ciphertext);
  if (rawKey.length !== LIMITS.keyBytes) {
    throw new DecryptError("key has the wrong length");
  }
  if (ivBytes.length !== LIMITS.ivBytes) {
    throw new DecryptError("IV has the wrong length");
  }
  let padded;
  try {
    const key = await cryptoImpl.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["decrypt"]);
    padded = new Uint8Array(await cryptoImpl.subtle.decrypt(algorithm(ivBytes), key, cipherBytes));
  } catch {
    throw new DecryptError("authentication failed");
  }
  try {
    // ignoreBOM keeps a leading U+FEFF: it is part of the secret, not a marker.
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(unpad(padded));
  } catch (error) {
    if (error instanceof DecryptError) {
      throw error;
    }
    throw new DecryptError("plaintext is not valid UTF-8");
  }
}

/**
 * Derive the redemption verifier from the key in a link, and its SHA-256.
 *
 * HKDF-SHA256 with its own label, so the verifier is a different value from
 * the encryption key and reveals nothing about it. The sender's browser sends
 * only `verifierHash` when it stores a secret. The recipient's browser sends
 * `verifier` when it asks for the secret, and the server compares its hash
 * with the stored one before it claims anything.
 *
 * @returns {Promise<{verifier: string, verifierHash: string}>} base64url strings
 */
export async function redemptionProof(keyText, cryptoImpl = globalThis.crypto) {
  const rawKey = fromBase64Url(keyText);
  if (rawKey.length !== LIMITS.keyBytes) {
    throw new DecryptError("key has the wrong length");
  }
  const base = await cryptoImpl.subtle.importKey("raw", rawKey, "HKDF", false, ["deriveBits"]);
  const bits = await cryptoImpl.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode(LIMITS.verifierInfo) },
    base,
    LIMITS.verifierBytes * 8,
  );
  const verifier = new Uint8Array(bits);
  const verifierHash = new Uint8Array(await cryptoImpl.subtle.digest("SHA-256", verifier));
  return { verifier: toBase64Url(verifier), verifierHash: toBase64Url(verifierHash) };
}

/** Build the part of the link after "#". */
export function buildFragment(id, key) {
  return `${id}.${key}`;
}

/**
 * Parse a link fragment. Returns null for anything that is not exactly an id
 * and a full-length key, so a truncated link is rejected in the browser
 * before any request is made and cannot burn the secret.
 */
export function parseFragment(hash) {
  const text = typeof hash === "string" && hash.startsWith("#") ? hash.slice(1) : hash;
  const match = typeof text === "string" ? FRAGMENT_PATTERN.exec(text) : null;
  return match ? { id: match[1], key: match[2] } : null;
}
