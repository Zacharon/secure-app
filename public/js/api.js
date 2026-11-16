// Calls to the two API endpoints. Only ciphertext, IV, the verifier's hash,
// the id and the verifier are ever sent. Never the key, never the plaintext.

export class ApiError extends Error {
  constructor(code, status) {
    super(`API error: ${code}`);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
  }
}

async function post(path, body, fetchImpl) {
  let response;
  try {
    response = await fetchImpl(path, {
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
  let data = null;
  try {
    data = await response.json();
  } catch {
    // Not JSON. Handled below as an error with no code from the server.
  }
  if (!response.ok || data === null) {
    const fallback = response.status === 429 ? "rate_limited" : "unexpected";
    throw new ApiError(typeof data?.error === "string" ? data.error : fallback, response.status);
  }
  return data;
}

/** @returns {Promise<{id: string, expiresAt: number}>} */
export function createSecret({ v, ciphertext, iv, ttl, verifierHash }, fetchImpl = globalThis.fetch) {
  return post("/api/secrets", { v, ciphertext, iv, ttl, verifierHash }, fetchImpl);
}

/** @returns {Promise<{v: number, ciphertext: string, iv: string}>} */
export function revealSecret(id, verifier, fetchImpl = globalThis.fetch) {
  return post("/api/secrets/reveal", { id, verifier }, fetchImpl);
}
