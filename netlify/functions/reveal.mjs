// POST /api/secrets/reveal. Returns a ciphertext once and deletes it.
//
// It is a POST with the id in the body, not a GET with the id in the URL, so
// a link scanner or chat preview that fetches a link cannot consume a secret
// and the id does not appear in request-URL logs.

import { getStore } from "@netlify/blobs";

import { handleReveal } from "../../src/server/handlers.js";
import { createSecretStore, storeNameForContext } from "../../src/server/store.js";

export default async (request, context) =>
  handleReveal(request, {
    store: createSecretStore(getStore({ name: storeNameForContext(context?.deploy?.context), consistency: "strong" })),
  });

export const config = {
  path: "/api/secrets/reveal",
  method: "POST",
  rateLimit: {
    windowLimit: 30,
    windowSize: 60,
    aggregateBy: ["ip", "domain"],
  },
};
