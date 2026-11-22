import assert from "node:assert/strict";
import { test } from "node:test";

import {
  DecryptError,
  SecretTooLargeError,
  buildFragment,
  decryptSecret,
  encryptSecret,
  fromBase64Url,
  pad,
  parseFragment,
  redemptionProof,
  toBase64Url,
  unpad,
  utf8ByteLength,
} from "../public/js/crypto.js";
import { LIMITS } from "../public/js/limits.js";

const flip = (text, index) => text.slice(0, index) + (text[index] === "A" ? "B" : "A") + text.slice(index + 1);

test("round trip returns the original text", async () => {
  for (const plaintext of ["hunter2", "", "line one\nline two\ttabbed", "naïve café 日本語 🔐", "<b>not html</b>"]) {
    const { ciphertext, iv, key } = await encryptSecret(plaintext);
    assert.equal(await decryptSecret({ ciphertext, iv }, key), plaintext);
  }
});

test("a secret of exactly the maximum size round trips", async () => {
  const plaintext = "é".repeat(LIMITS.maxPlaintextBytes / 2);
  assert.equal(utf8ByteLength(plaintext), LIMITS.maxPlaintextBytes);
  const { ciphertext, iv, key } = await encryptSecret(plaintext);
  assert.equal(await decryptSecret({ ciphertext, iv }, key), plaintext);
});

test("a secret one byte over the maximum is refused before encryption", async () => {
  await assert.rejects(encryptSecret("x".repeat(LIMITS.maxPlaintextBytes + 1)), SecretTooLargeError);
  // The limit counts bytes, not characters.
  await assert.rejects(encryptSecret("é".repeat(LIMITS.maxPlaintextBytes / 2 + 1)), SecretTooLargeError);
});

test("every ciphertext has the same length, so length says nothing about the secret", async () => {
  const lengths = new Set();
  for (const size of [0, 1, 100, LIMITS.maxPlaintextBytes]) {
    const { ciphertext, iv, key } = await encryptSecret("x".repeat(size));
    lengths.add(ciphertext.length);
    assert.equal(fromBase64Url(ciphertext).length, LIMITS.ciphertextBytes);
    assert.equal(iv.length, LIMITS.ivChars);
    assert.equal(key.length, LIMITS.keyChars);
  }
  assert.deepEqual([...lengths], [LIMITS.ciphertextChars]);
});

test("key and IV are new for every secret", async () => {
  const first = await encryptSecret("same text");
  const second = await encryptSecret("same text");
  assert.notEqual(first.key, second.key);
  assert.notEqual(first.iv, second.iv);
  assert.notEqual(first.ciphertext, second.ciphertext);
});

test("a tampered ciphertext fails authentication", async () => {
  const { ciphertext, iv, key } = await encryptSecret("authentic");
  for (const index of [0, 100, ciphertext.length - 3]) {
    await assert.rejects(decryptSecret({ ciphertext: flip(ciphertext, index), iv }, key), DecryptError);
  }
  // Control: the untouched ciphertext still decrypts.
  assert.equal(await decryptSecret({ ciphertext, iv }, key), "authentic");
});

test("a tampered IV, a wrong key and a truncated key all fail", async () => {
  const { ciphertext, iv, key } = await encryptSecret("authentic");
  await assert.rejects(decryptSecret({ ciphertext, iv: flip(iv, 3) }, key), DecryptError);
  await assert.rejects(decryptSecret({ ciphertext, iv }, flip(key, 7)), DecryptError);
  await assert.rejects(decryptSecret({ ciphertext, iv }, key.slice(0, -2)), DecryptError);
  await assert.rejects(decryptSecret({ ciphertext, iv: iv.slice(0, -2) }, key), DecryptError);
  await assert.rejects(decryptSecret({ ciphertext: "not base64url!", iv }, key), DecryptError);
});

test("a ciphertext made for another format version does not decrypt", async () => {
  // The additional authenticated data binds a ciphertext to "read-once/v1".
  const rawKey = crypto.getRandomValues(new Uint8Array(LIMITS.keyBytes));
  const ivBytes = crypto.getRandomValues(new Uint8Array(LIMITS.ivBytes));
  const cryptoKey = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt"]);
  const other = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: ivBytes, additionalData: new TextEncoder().encode("read-once/v2") },
    cryptoKey,
    pad(new TextEncoder().encode("hello")),
  );
  await assert.rejects(
    decryptSecret({ ciphertext: toBase64Url(new Uint8Array(other)), iv: toBase64Url(ivBytes) }, toBase64Url(rawKey)),
    DecryptError,
  );
});

test("padding round trips and rejects a bad length prefix", () => {
  const bytes = new TextEncoder().encode("abc");
  assert.deepEqual([...unpad(pad(bytes))], [...bytes]);
  assert.equal(pad(bytes).length, LIMITS.paddedBytes);
  const forged = new Uint8Array(LIMITS.paddedBytes).fill(0xff);
  assert.throws(() => unpad(forged), DecryptError);
  assert.throws(() => unpad(new Uint8Array(10)), DecryptError);
});

test("base64url helpers round trip and reject other alphabets", () => {
  const bytes = crypto.getRandomValues(new Uint8Array(33));
  assert.deepEqual([...fromBase64Url(toBase64Url(bytes))], [...bytes]);
  assert.doesNotMatch(toBase64Url(new Uint8Array([251, 255, 254])), /[+/=]/);
  for (const bad of ["ab+/", "ab==", "a b", 42, "abcde"]) {
    assert.throws(() => fromBase64Url(bad), DecryptError);
  }
});

test("a link fragment parses only when it is complete", async () => {
  const { key } = await encryptSecret("x");
  const id = `tabc12.${"A".repeat(LIMITS.idRandomChars)}`;
  const fragment = buildFragment(id, key);
  assert.deepEqual(parseFragment(`#${fragment}`), { id, key });
  assert.deepEqual(parseFragment(fragment), { id, key });
  // Truncated, padded or empty links are refused in the browser, before any request.
  for (const bad of ["", "#", `#${fragment.slice(0, -1)}`, `#${fragment}x`, `#${id}`, `#${id}.`, "#<script>", null, undefined]) {
    assert.equal(parseFragment(bad), null);
  }
});

test("the redemption verifier is derived from the key, differs from it, and changes with any change to it", async () => {
  const { key } = await encryptSecret("x");
  const first = await redemptionProof(key);
  const again = await redemptionProof(key);
  assert.deepEqual(first, again, "the same key always gives the same verifier");
  assert.equal(first.verifier.length, LIMITS.verifierChars);
  assert.equal(first.verifierHash.length, LIMITS.verifierChars);
  assert.notEqual(first.verifier, key);
  assert.notEqual(first.verifierHash, first.verifier);
  // The hash is SHA-256 of the verifier's bytes, which is what the server recomputes.
  const recomputed = toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", fromBase64Url(first.verifier))));
  assert.equal(first.verifierHash, recomputed);
  // One character wrong in the key gives a different verifier.
  const typo = await redemptionProof(flip(key, 10));
  assert.notEqual(typo.verifier, first.verifier);
  assert.notEqual((await redemptionProof((await encryptSecret("x")).key)).verifier, first.verifier);
  await assert.rejects(redemptionProof(key.slice(0, -2)), DecryptError);
});

test("regression: a secret that starts with U+FEFF comes back unchanged", async () => {
  // TextDecoder drops a leading byte order mark unless told not to, so the
  // recipient got different text from what was sent (sprint review, 2026-11-21).
  for (const text of ["﻿secret", "﻿", "﻿﻿two"]) {
    const sealed = await encryptSecret(text);
    assert.equal(await decryptSecret(sealed, sealed.key), text);
  }
});
