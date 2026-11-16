// POST /api/secrets. Stores one ciphertext and returns its id.

import { getStore } from "@netlify/blobs";

import { handleCreate } from "../../src/server/handlers.js";
import { createSecretStore, storeNameForContext } from "../../src/server/store.js";

export default async (request, context) =>
  handleCreate(request, {
    store: createSecretStore(getStore({ name: storeNameForContext(context?.deploy?.context), consistency: "strong" })),
  });

export const config = {
  path: "/api/secrets",
  method: "POST",
  // Per client IP. See docs/operations.md for what this does not cover.
  rateLimit: {
    windowLimit: 10,
    windowSize: 60,
    aggregateBy: ["ip", "domain"],
  },
};
