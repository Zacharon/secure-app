#!/usr/bin/env node
// Measures the one-time read under simultaneous readers on two local stores.
//
//   node scripts/race-probe.mjs [--json] [--rounds 10] [--readers 12]
//
// Why this exists: the one-time guarantee rests on a create-only write
// (`onlyIfNew`). The in-memory store makes that write atomic. The local
// BlobsServer that ships with @netlify/blobs does not: it checks for the file
// and writes it in separate steps. So this probe shows two things on a store
// with a weak create-only write:
//   - a claim alone lets several readers win
//   - the claim plus the read-back used in src/server/store.js lets fewer win
//
// The numbers depend on timing and differ between runs and machines, so they
// are printed, not committed. Neither store is Netlify's hosted store. See
// docs/threat-model.md, "The one-time read".

import { mkdir, mkdtemp, rm } from "node:fs/promises";
import path from "node:path";

import { encryptSecret } from "../public/js/crypto.js";
import { LIMITS } from "../public/js/limits.js";
import { newId } from "../src/server/ids.js";
import { MemoryBlobs } from "../src/server/memory-blobs.js";
import { createSecretStore } from "../src/server/store.js";
import { createClaimOnlyStore } from "../test/fixtures/broken-stores.js";
import { ROOT, finish } from "./lib/cli.mjs";

// The Blobs client waits 5 seconds before it retries a failed request, unless
// NODE_ENV is "test". The local server does fail some simultaneous writes, so
// without this switch a run can take minutes. It must be set before the
// client is loaded, hence the dynamic imports.
process.env.NODE_ENV = "test";
const { getStore } = await import("@netlify/blobs");
const { BlobsServer } = await import("@netlify/blobs/server");

const args = process.argv.slice(2);
const option = (name, fallback) => (args.includes(name) ? Number(args[args.indexOf(name) + 1]) : fallback);
const rounds = option("--rounds", 10);
const readers = option("--readers", 12);

async function measure(blobs, storeFactory) {
  const store = storeFactory(blobs);
  const { ciphertext, iv } = await encryptSecret("race probe, synthetic");
  const winnersPerRound = [];
  let storeErrors = 0;
  for (let round = 0; round < rounds; round += 1) {
    const id = newId(3600, Date.now());
    await store.put(id, { v: LIMITS.version, ciphertext, iv });
    const attempt = () =>
      store.consume(id).catch(() => {
        storeErrors += 1;
        return null;
      });
    const results = await Promise.all(Array.from({ length: readers }, attempt));
    winnersPerRound.push(results.filter((record) => record !== null).length);
  }
  return { winnersPerRound, most: Math.max(...winnersPerRound), fewest: Math.min(...winnersPerRound), storeErrors };
}

await mkdir(path.join(ROOT, ".tmp"), { recursive: true });
const directory = await mkdtemp(path.join(ROOT, ".tmp", "race-"));
const token = "race-probe-token";
const server = new BlobsServer({ directory, token, logger: () => {} });
const { address } = await server.start();
const emulator = (name) =>
  getStore({ name, edgeURL: address, uncachedEdgeURL: address, siteID: "probe-site", token, consistency: "strong" });

let result;
try {
  result = {
    rounds,
    readers,
    memory: {
      claimAndReadBack: await measure(new MemoryBlobs(), createSecretStore),
      claimOnly: await measure(new MemoryBlobs(), createClaimOnlyStore),
    },
    emulator: {
      claimAndReadBack: await measure(emulator("with-read-back"), createSecretStore),
      claimOnly: await measure(emulator("claim-only"), createClaimOnlyStore),
    },
  };
} finally {
  await server.stop();
  await rm(directory, { recursive: true, force: true });
}

// The probe reports. It passes if the atomic store behaved as an atomic store.
const exactlyOne = (m) => m.most === 1 && m.fewest === 1;
result.pass = exactlyOne(result.memory.claimAndReadBack) && exactlyOne(result.memory.claimOnly);

finish(result, (r) => {
  const line = (label, m) => `  ${label.padEnd(44)} winners per round: ${m.winnersPerRound.join(" ")}   (most ${m.most}, fewest ${m.fewest}, store errors ${m.storeErrors})`;
  return [
    `One-time read under ${r.readers} simultaneous readers, ${r.rounds} rounds. Correct is 1 winner per round.`,
    "In-memory store (create-only write is atomic)",
    line("claim + read-back (the real store code)", r.memory.claimAndReadBack),
    line("claim only (fixture)", r.memory.claimOnly),
    "Local BlobsServer from @netlify/blobs (create-only write is NOT atomic)",
    line("claim + read-back (the real store code)", r.emulator.claimAndReadBack),
    line("claim only (fixture)", r.emulator.claimOnly),
    "More than 1 is a double read. 0 means every reader was refused and the secret was lost unread.",
    "Timing-dependent. Neither store is Netlify's hosted store.",
  ].join("\n");
});
