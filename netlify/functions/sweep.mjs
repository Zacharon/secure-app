// Scheduled, hourly. Deletes expired ciphertexts and claim markers and sets
// the intake brake. Scheduled functions cannot be called by URL in production.

import { getStore } from "@netlify/blobs";

import { handleSweep } from "../../src/server/handlers.js";
import { STORE_NAME, createSecretStore } from "../../src/server/store.js";

export default async () => {
  await handleSweep({
    store: createSecretStore(getStore({ name: STORE_NAME, consistency: "strong" })),
  });
};

export const config = {
  schedule: "@hourly",
};
