#!/usr/bin/env node
// Owner's purge: delete stored secrets whose expiry falls in a range. For
// clearing junk after storage has been filled (docs/operations.md).
//
//   netlify blobs:list secrets --json > keys.json
//   node scripts/purge.mjs --list keys.json --expires-after 2026-12-01T00:00:00Z [--expires-before ...] [--json]
//   node scripts/purge.mjs ... --confirm      actually delete, through the Netlify CLI
//
// Every id carries its own expiry time, so the list of keys is enough to
// choose. Without --confirm this prints the plan and deletes nothing. Claim
// markers are never deleted, so a secret that was already read stays read.
//
// It deletes unread secrets of real users too, if their expiry is in the
// range. That is the price of the purge, and why it is a manual step.
//
// The selection is tested. The CLI calls it makes with --confirm have not been
// run: nothing has been deployed.

import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { expiryOf, isWellFormedId } from "../src/server/ids.js";
import { SECRET_PREFIX, STORE_NAME } from "../src/server/store.js";
import { finish, run, toolPath } from "./lib/cli.mjs";

/**
 * Keys of stored secrets whose expiry is at or after `afterMs` and before
 * `beforeMs`. Accepts the JSON `netlify blobs:list --json` prints: an object
 * with a `blobs` array, or a bare array, of { key } entries.
 */
export function selectForPurge(listing, { afterMs, beforeMs = Number.POSITIVE_INFINITY }) {
  const entries = Array.isArray(listing) ? listing : (listing?.blobs ?? []);
  return entries
    .map((entry) => (typeof entry === "string" ? entry : entry?.key))
    .filter((key) => typeof key === "string" && key.startsWith(SECRET_PREFIX))
    .filter((key) => {
      const id = key.slice(SECRET_PREFIX.length);
      if (!isWellFormedId(id)) {
        return false;
      }
      const expiresMs = expiryOf(id) * 1000;
      return expiresMs >= afterMs && expiresMs < beforeMs;
    })
    .sort();
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const option = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);
  const listFile = option("--list");
  const afterMs = Date.parse(option("--expires-after") ?? "");
  const beforeText = option("--expires-before");
  const beforeMs = beforeText === undefined ? Number.POSITIVE_INFINITY : Date.parse(beforeText);
  if (!listFile || Number.isNaN(afterMs) || Number.isNaN(beforeMs)) {
    console.error("Usage: node scripts/purge.mjs --list <keys.json> --expires-after <ISO date> [--expires-before <ISO date>] [--confirm] [--json]");
    process.exit(2);
  }
  const keys = selectForPurge(JSON.parse(readFileSync(listFile, "utf8")), { afterMs, beforeMs });
  const netlify = toolPath("netlify", "NETLIFY_BIN");
  const result = { store: STORE_NAME, selected: keys.length, keys, confirmed: args.includes("--confirm"), deleted: 0, failed: 0 };
  if (result.confirmed) {
    for (const key of keys) {
      // The CLI is a .cmd shim on Windows, so it is started through a shell.
      const outcome = run(`${netlify} blobs:delete ${STORE_NAME} ${key} --force`, [], { shell: true });
      if (outcome.status === 0) {
        result.deleted += 1;
      } else {
        result.failed += 1;
      }
    }
  }
  result.pass = !result.confirmed || result.failed === 0;
  finish(result, (r) =>
    [
      `Purge of store "${r.store}": ${r.selected} secret(s) with expiry in the range`,
      ...(r.confirmed ? [`Deleted ${r.deleted}, failed ${r.failed}`] : ["Plan only. Nothing was deleted. Add --confirm to delete:", ...r.keys.map((key) => `  netlify blobs:delete ${r.store} ${key} --force`)]),
    ].join("\n"),
  );
}
