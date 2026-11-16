// Repository hygiene: nothing committed may carry a local path, a personal
// email address or marketing words, and the README must not claim a deploy
// that has not happened.

import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { checkReadmeStatus } from "../scripts/lib/policy.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SKIP_DIRS = new Set(["node_modules", ".git", ".tmp", ".netlify"]);
const SELF = "test/hygiene.test.js";

async function listFiles(directory = ROOT) {
  const files = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) {
        files.push(...(await listFiles(full)));
      }
    } else {
      files.push(path.relative(ROOT, full).split(path.sep).join("/"));
    }
  }
  return files.sort();
}

const files = (await listFiles()).filter((file) => file !== SELF);
const texts = new Map();
for (const file of files) {
  texts.set(file, await readFile(path.join(ROOT, file), "utf8"));
}

function findAll(pattern, { only = () => true } = {}) {
  const hits = [];
  for (const [file, text] of texts) {
    if (!only(file)) {
      continue;
    }
    text.split("\n").forEach((line, index) => {
      if (pattern.test(line)) {
        hits.push(`${file}:${index + 1}`);
      }
    });
  }
  return hits;
}

test("no local path, user name or private project name is committed", () => {
  // The first pattern is a drive-letter path: a lone letter, a colon, a backslash.
  for (const pattern of [/(?<![A-Za-z])[A-Za-z]:\\\w/, /\bUsers\b/, /zacha(?!r)/, /AEOS/, /Obsidian/, /\bvault\b/i, /_tools/, /AppData/, /\/home\/\w+/]) {
    assert.deepEqual(findAll(pattern, { only: (file) => file !== "package-lock.json" }), [], String(pattern));
  }
});

test("the only email addresses are the two noreply commit identities", () => {
  const allowed = new Set(["noreply@anthropic.com", "113211893+Zacharon@users.noreply.github.com"]);
  const found = new Set();
  for (const [file, text] of texts) {
    if (file === "package-lock.json") {
      continue;
    }
    // An address ends in a top-level domain made of letters, which is what
    // separates it from "package@1.2.3".
    for (const match of text.matchAll(/[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}\b/g)) {
      found.add(match[0]);
    }
  }
  assert.deepEqual([...found].filter((address) => !allowed.has(address)), []);
});

test("docs avoid marketing words and em dashes", () => {
  const docs = (file) => file.endsWith(".md") || file.endsWith(".html");
  for (const pattern of [/production-ready/i, /enterprise-grade/i, /blazing/i, /\brobust/i, /seamless/i, /—/]) {
    assert.deepEqual(findAll(pattern, { only: docs }), [], String(pattern));
  }
});

test("the README states who wrote it, that data is synthetic, and a status that matches its markers", () => {
  const readme = texts.get("README.md");
  assert.match(readme, /written by an AI agent/i);
  assert.match(readme, /synthetic/i);
  assert.match(readme, /```mermaid/);
  // Deployment and CI status come from explicit markers, so the owner's
  // post-deploy edit passes. See checkReadmeStatus in scripts/lib/policy.mjs.
  assert.deepEqual(checkReadmeStatus(readme), []);
});

test("DIRECTION.md keeps the required sections and the corrections notice", () => {
  const direction = texts.get("DIRECTION.md");
  for (const heading of ["Goal brief", "Decisions", "Corrections", "What the AI got wrong", "Verification", "Out of scope"]) {
    assert.match(direction, new RegExp(`^## \\d\\. ${heading}`, "m"), heading);
  }
  assert.ok(
    direction.includes(
      "> **Status: no owner review of this code yet.** This repository was built by an AI agent from the brief above in one autonomous run. Entries below are real or absent. The owner adds entries as they review.",
    ),
  );
});

test("every relative link in the docs points at a file that exists", () => {
  const broken = [];
  for (const [file, text] of texts) {
    if (!file.endsWith(".md")) {
      continue;
    }
    for (const match of text.matchAll(/\]\(([^)\s]+)\)/g)) {
      const target = match[1].split("#")[0];
      if (target === "" || /^[a-z]+:/i.test(target)) {
        continue;
      }
      const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(file), target)).replace(/\/$/, "");
      if (!texts.has(resolved) && !files.some((candidate) => candidate.startsWith(`${resolved}/`))) {
        broken.push(`${file} -> ${target}`);
      }
    }
  }
  assert.deepEqual(broken, []);
});
