// HTTP helpers for the API functions.
//
// Netlify's custom headers (public/_headers) apply only to static files, so
// every API response sets its own headers here.

export const API_HEADERS = Object.freeze({
  "Cache-Control": "no-store",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Content-Type": "application/json; charset=utf-8",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
});

// The only error bodies the API ever sends. Nothing from the request and
// nothing from an exception is echoed back.
export const ERRORS = Object.freeze({
  method_not_allowed: 405,
  cross_site: 403,
  unsupported_media_type: 415,
  payload_too_large: 413,
  invalid_json: 400,
  invalid_request: 400,
  intake_closed: 503,
  not_found: 404,
  internal: 500,
});

export class RequestError extends Error {
  constructor(code) {
    super(code);
    this.name = "RequestError";
    this.code = code;
  }
}

export function jsonResponse(status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), { status, headers: { ...API_HEADERS, ...extraHeaders } });
}

export function errorResponse(code) {
  const extra = code === "method_not_allowed" ? { Allow: "POST" } : {};
  return jsonResponse(ERRORS[code], { error: code }, extra);
}

/**
 * Checks that apply to every API request before the body is read.
 * Throws RequestError.
 */
export function assertApiRequest(request) {
  if (request.method !== "POST") {
    throw new RequestError("method_not_allowed");
  }
  // Browsers set Sec-Fetch-Site and page scripts cannot change it. A request
  // started by another site is refused. Clients that are not browsers do not
  // send the header and are not the threat this check is for.
  const fetchSite = request.headers.get("sec-fetch-site");
  if (fetchSite !== null && fetchSite !== "same-origin") {
    throw new RequestError("cross_site");
  }
  const mediaType = (request.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
  if (mediaType !== "application/json") {
    throw new RequestError("unsupported_media_type");
  }
}

/**
 * Read a JSON request body, refusing anything longer than `maxBytes`. The
 * declared length is checked first, then the bytes are counted as they arrive
 * so a missing or false Content-Length cannot get a large body read.
 */
export async function readJsonBody(request, maxBytes) {
  const declared = request.headers.get("content-length");
  if (declared !== null && (!/^\d{1,9}$/.test(declared) || Number(declared) > maxBytes)) {
    throw new RequestError("payload_too_large");
  }
  const chunks = [];
  let total = 0;
  if (request.body) {
    const reader = request.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new RequestError("payload_too_large");
      }
      chunks.push(value);
    }
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new RequestError("invalid_json");
  }
}
