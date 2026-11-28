// Calls to the two API endpoints. Only ciphertext, IV, the verifier's hash,
// the id and the verifier are ever sent. Never the key, never the plaintext.

import { ID_PATTERN, LIMITS, isBase64UrlOfLength } from "./limits.js";

const CREATE = {
  path: "/api/secrets",
  status: 201,
  refusalStatus: 503,
  refusalCode: "intake_closed",
  accepts(data) {
    return typeof data?.id === "string" &&
      ID_PATTERN.test(data.id) &&
      Number.isSafeInteger(data.expiresAt) &&
      data.id.startsWith(`${data.expiresAt.toString(36)}.`);
  },
};

const REVEAL = {
  path: "/api/secrets/reveal",
  status: 200,
  refusalStatus: 404,
  refusalCode: "not_found",
  accepts(data) {
    return data?.v === LIMITS.version &&
      isBase64UrlOfLength(data.ciphertext, LIMITS.ciphertextChars) &&
      isBase64UrlOfLength(data.iv, LIMITS.ivChars);
  },
};

export class ApiError extends Error {
  constructor(code, status) {
    super(`API error: ${code}`);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
  }
}

async function post(contract, body, fetchImpl) {
  let response;
  try {
    response = await fetchImpl(contract.path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
    });
  } catch {
    throw new ApiError("network", 0);
  }
  const { status } = response;
  if (status === 429) {
    // The hosting platform can rate limit before the function runs.
    throw new ApiError("rate_limited", status);
  }
  let data = null;
  try {
    data = await response.json();
  } catch {
    // There is no usable reply. The operation may already have run.
  }
  if (status === contract.refusalStatus && data?.error === contract.refusalCode) {
    throw new ApiError(contract.refusalCode, status);
  }
  if (status !== contract.status || !contract.accepts(data)) {
    throw new ApiError("unexpected", status);
  }
  return data;
}

/** @returns {Promise<{id: string, expiresAt: number}>} */
export function createSecret({ v, ciphertext, iv, ttl, verifierHash }, fetchImpl = globalThis.fetch) {
  return post(CREATE, { v, ciphertext, iv, ttl, verifierHash }, fetchImpl);
}

/** @returns {Promise<{v: number, ciphertext: string, iv: string}>} */
export function revealSecret(id, verifier, fetchImpl = globalThis.fetch) {
  return post(REVEAL, { id, verifier }, fetchImpl);
}
