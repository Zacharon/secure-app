import assert from "node:assert/strict";
import { test } from "node:test";

import { encryptSecret, redemptionProof } from "../public/js/crypto.js";
import { ID_PATTERN, LIMITS } from "../public/js/limits.js";
import { RequestError } from "../src/server/http.js";
import { expiryOf, isExpired, isLive, isWellFormedId, newId } from "../src/server/ids.js";
import { validateCreate, validateReveal } from "../src/server/validate.js";

const NOW = Date.UTC(2026, 0, 15, 12, 0, 0);

async function validBody() {
  const { ciphertext, iv, key } = await encryptSecret("synthetic");
  const { verifierHash } = await redemptionProof(key);
  return { v: 1, ciphertext, iv, ttl: 3600, verifierHash };
}

const refused = (action) => assert.throws(action, (error) => error instanceof RequestError && error.code === "invalid_request");

test("a well-formed create body is accepted and returned field by field", async () => {
  const body = await validBody();
  assert.deepEqual(validateCreate(body), body);
  for (const ttl of LIMITS.ttlSeconds) {
    assert.equal(validateCreate({ ...body, ttl }).ttl, ttl);
  }
});

test("create bodies of any other shape are refused", async () => {
  const body = await validBody();
  const bad = [
    null,
    undefined,
    "text",
    7,
    [],
    [body],
    {},
    { ...body, extra: 1 },
    { ...body, __proto__: { polluted: true }, filename: "x" },
    { v: body.v, ciphertext: body.ciphertext, iv: body.iv },
    { ...body, v: 0 },
    { ...body, v: "1" },
    { ...body, ciphertext: "" },
    { ...body, ciphertext: body.ciphertext.slice(1) },
    { ...body, ciphertext: `${body.ciphertext}A` },
    { ...body, ciphertext: `${body.ciphertext.slice(1)}=` },
    { ...body, ciphertext: `${body.ciphertext.slice(1)}/` },
    { ...body, ciphertext: [body.ciphertext] },
    { ...body, iv: "" },
    { ...body, iv: `${body.iv}A` },
    { ...body, iv: 12 },
    { ...body, ttl: 0 },
    { ...body, ttl: -3600 },
    { ...body, ttl: 3600.5 },
    { ...body, ttl: "3600" },
    { ...body, ttl: 604801 },
    { ...body, ttl: null },
    { v: body.v, ciphertext: body.ciphertext, iv: body.iv, ttl: body.ttl },
    { ...body, verifierHash: "" },
    { ...body, verifierHash: body.verifierHash.slice(1) },
    { ...body, verifierHash: `${body.verifierHash}A` },
    { ...body, verifierHash: `${body.verifierHash.slice(1)}+` },
    { ...body, verifierHash: 7 },
  ];
  for (const candidate of bad) {
    refused(() => validateCreate(candidate));
  }
});

test("reveal accepts only { id, verifier } with both well-formed", async () => {
  const id = newId(3600, NOW);
  const { verifier } = await redemptionProof((await encryptSecret("x")).key);
  assert.deepEqual(validateReveal({ id, verifier }), { id, verifier });
  for (const candidate of [
    null,
    [],
    {},
    { id },
    { verifier },
    { id, verifier, extra: 1 },
    { id: "", verifier },
    { id: 5, verifier },
    { id: `${id} `, verifier },
    { id: `/${id}`, verifier },
    { ID: id, verifier },
    { id, verifier: "" },
    { id, verifier: verifier.slice(1) },
    { id, verifier: `${verifier}A` },
    { id, verifier: `${verifier.slice(1)}=` },
    { id, verifier: 12 },
  ]) {
    refused(() => validateReveal(candidate));
  }
});

test("a new id carries its expiry and 16 bytes from the CSPRNG", () => {
  const requested = [];
  const spy = {
    getRandomValues(array) {
      requested.push(array.length);
      return crypto.getRandomValues(array);
    },
  };
  const id = newId(86400, NOW, spy);
  assert.match(id, ID_PATTERN);
  assert.deepEqual(requested, [LIMITS.idRandomBytes]);
  assert.equal(expiryOf(id), Math.floor(NOW / 1000) + 86400);
  assert.equal(id.split(".")[1].length, LIMITS.idRandomChars);
});

test("ids do not repeat", () => {
  const ids = new Set(Array.from({ length: 5000 }, () => newId(3600, NOW)));
  assert.equal(ids.size, 5000);
});

test("expiry is judged from the id alone", () => {
  const id = newId(3600, NOW);
  assert.equal(isExpired(id, NOW), false);
  assert.equal(isExpired(id, NOW + 3600 * 1000 - 1), false);
  assert.equal(isExpired(id, NOW + 3600 * 1000), true);
  assert.equal(isLive(id, NOW), true);
  assert.equal(isLive(id, NOW + 3600 * 1000), false);
  // An id that claims to expire later than the server would ever allow.
  const tooFar = newId(LIMITS.maxTtlSeconds + 60, NOW);
  assert.equal(isLive(tooFar, NOW), false);
});

test("malformed ids are recognised without touching anything else", () => {
  for (const bad of ["", "abc", "abc.def", `${"z".repeat(9)}.${"A".repeat(22)}`, `tabc12.${"A".repeat(21)}`, `TABC12.${"A".repeat(22)}`, 5, null, undefined, {}]) {
    assert.equal(isWellFormedId(bad), false);
  }
});
