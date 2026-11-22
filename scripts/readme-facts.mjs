#!/usr/bin/env node
// Every number in the README comes from here.
//
//   node scripts/readme-facts.mjs           print the facts table
//   node scripts/readme-facts.mjs --json    the same values as JSON
//   node scripts/readme-facts.mjs --write   rewrite the table in README.md
//   node scripts/readme-facts.mjs --check   fail if README.md is out of date
//
// The table sits between the two "facts" marker comments in README.md. The
// values are read from the code, the lockfile and the last generated report,
// never typed by hand. demo.mjs runs the check.

import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { LIMITS } from "../public/js/limits.js";
import { CLAIM_GRACE_SECONDS, SWEEP_DEFAULTS } from "../src/server/store.js";
import { ROOT, wantsJson } from "./lib/cli.mjs";

const START = "<!-- facts:start -->";
const END = "<!-- facts:end -->";
const README = path.join(ROOT, "README.md");

const readJson = async (relative) => JSON.parse(await readFile(path.join(ROOT, relative), "utf8"));
const loadConfig = async (name) =>
  (await import(pathToFileURL(path.join(ROOT, "netlify", "functions", `${name}.mjs`)).href)).config;

function lifetime(seconds) {
  const hours = seconds / 3600;
  return hours < 24 ? `${hours} hour${hours === 1 ? "" : "s"}` : `${hours / 24} day${hours === 24 ? "" : "s"}`;
}

export async function collectFacts() {
  const report = await readJson("reports/security-checks.json");
  const manifest = await readJson("package.json");
  const lock = await readJson("package-lock.json");
  const create = await loadConfig("create");
  const reveal = await loadConfig("reveal");
  const sweep = await loadConfig("sweep");
  const limit = (config) => `${config.rateLimit.windowLimit} requests per ${config.rateLimit.windowSize} seconds per IP`;
  const runtime = Object.entries(manifest.dependencies);
  return [
    ["Security checks passing", `${report.summary.passed} of ${report.summary.total}`, "reports/security-checks.json"],
    ["Tests passing", `${report.tests.passed} of ${report.tests.total}`, "reports/security-checks.json"],
    ["Largest secret", `${LIMITS.maxPlaintextBytes} bytes of UTF-8 text`, "public/js/limits.js"],
    ["Stored size of every secret", `${LIMITS.ciphertextBytes} bytes, whatever its length`, "public/js/limits.js"],
    ["Lifetimes offered", LIMITS.ttlSeconds.map(lifetime).join(", "), "public/js/limits.js"],
    ["Encryption key", `${LIMITS.keyBytes * 8}-bit AES-GCM, ${LIMITS.ivBytes * 8}-bit IV, new for each secret`, "public/js/limits.js"],
    ["Random part of an id", `${LIMITS.idRandomBytes * 8} bits`, "public/js/limits.js"],
    ["Largest request body", `${LIMITS.maxCreateBodyBytes} bytes to create, ${LIMITS.maxRevealBodyBytes} bytes to reveal`, "public/js/limits.js"],
    ["Rate limit, create", limit(create), "netlify/functions/create.mjs"],
    ["Rate limit, reveal", limit(reveal), "netlify/functions/reveal.mjs"],
    ["Expired-data sweep", sweep.schedule, "netlify/functions/sweep.mjs"],
    ["Hourly intake threshold (not a hard cap)", `${SWEEP_DEFAULTS.intakeThreshold} unexpired secret records plus expired keys (secrets and claim markers) the sweep has not yet deleted, counted hourly`, "src/server/store.js"],
    [
      "One client at the create limit reaches the threshold in",
      `${(SWEEP_DEFAULTS.intakeThreshold / (create.rateLimit.windowLimit * (3600 / create.rateLimit.windowSize))).toFixed(1)} hours`,
      "src/server/store.js, netlify/functions/create.mjs",
    ],
    [
      "Addresses at the create limit that reach it within one hour",
      `${Math.ceil(SWEEP_DEFAULTS.intakeThreshold / (create.rateLimit.windowLimit * (3600 / create.rateLimit.windowSize)))}`,
      "src/server/store.js, netlify/functions/create.mjs",
    ],
    ["Longest permitted unread lifetime", lifetime(LIMITS.maxTtlSeconds), "public/js/limits.js"],
    ["Claim marker kept after expiry", `${CLAIM_GRACE_SECONDS / 60} minutes`, "src/server/store.js"],
    ["Redemption verifier", `${LIMITS.verifierBytes * 8} bits, HKDF-SHA256 from the key; the server stores only its SHA-256`, "public/js/limits.js"],
    ["Runtime dependencies", `${runtime.length} (${runtime.map(([name, version]) => `${name} ${version}`).join(", ")})`, "package.json"],
    ["Development dependencies", `${Object.keys(manifest.devDependencies).length} (${Object.keys(manifest.devDependencies).join(", ")})`, "package.json"],
    ["Packages in the lockfile", `${Object.keys(lock.packages).length - 1}`, "package-lock.json"],
  ];
}

export function renderFacts(facts) {
  return [
    "| Fact | Value | Read from |",
    "|---|---|---|",
    ...facts.map(([name, value, source]) => `| ${name} | ${value} | \`${source}\` |`),
  ].join("\n");
}

function splitReadme(text) {
  const start = text.indexOf(START);
  const end = text.indexOf(END);
  if (start === -1 || end === -1 || end < start) {
    return null;
  }
  return { before: text.slice(0, start + START.length), current: text.slice(start + START.length, end).trim(), after: text.slice(end) };
}

/** @returns {Promise<{pass: boolean, detail: string}>} */
export async function checkReadmeFacts() {
  let text;
  try {
    text = (await readFile(README, "utf8")).replaceAll("\r\n", "\n");
  } catch {
    return { pass: false, detail: "README.md not found" };
  }
  const parts = splitReadme(text);
  if (parts === null) {
    return { pass: false, detail: "README.md has no facts markers" };
  }
  const wanted = renderFacts(await collectFacts());
  return parts.current === wanted
    ? { pass: true, detail: "the facts table in README.md matches the code and the report" }
    : { pass: false, detail: "the facts table in README.md is out of date; run: node scripts/readme-facts.mjs --write" };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const facts = await collectFacts();
  if (process.argv.includes("--write")) {
    const parts = splitReadme((await readFile(README, "utf8")).replaceAll("\r\n", "\n"));
    if (parts === null) {
      console.error("README.md has no facts markers");
      process.exit(1);
    }
    await writeFile(README, `${parts.before}\n${renderFacts(facts)}\n${parts.after}`);
    console.log("README.md facts table rewritten");
  } else if (process.argv.includes("--check")) {
    const result = await checkReadmeFacts();
    console.log(wantsJson() ? JSON.stringify(result, null, 2) : `${result.pass ? "PASS" : "FAIL"}  ${result.detail}`);
    process.exitCode = result.pass ? 0 : 1;
  } else if (wantsJson()) {
    console.log(JSON.stringify(facts.map(([fact, value, source]) => ({ fact, value, source })), null, 2));
  } else {
    console.log(renderFacts(facts));
  }
}
