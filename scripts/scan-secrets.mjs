#!/usr/bin/env node
// Secret scan with a negative control. Uses gitleaks.
//
//   node scripts/scan-secrets.mjs [--json]
//
// 1. The working tree must contain no secret.
// 2. Every commit in the git history must contain no secret.
// 3. A fixture file holding a synthetic key must be flagged. If it is not,
//    the scanner is not working and clean results above mean nothing.
//
// A scan counts as clean only if gitleaks exits 0 and writes an empty JSON
// report. A crash, a signal, an unexpected exit or a missing report is an
// ERROR and fails the gate (scripts/lib/tool-results.mjs).
//
// gitleaks is looked up on PATH. Set GITLEAKS_BIN to use a specific binary.

import path from "node:path";
import { fileURLToPath } from "node:url";

import { finish, mark, run as defaultRun, toolPath } from "./lib/cli.mjs";
import { GITLEAKS_LEAK_EXIT, interpretGitleaks } from "./lib/tool-results.mjs";

const COMMON = [
  "--no-banner",
  "--no-color",
  "--redact",
  "--report-format",
  "json",
  "--report-path",
  "-",
  "--exit-code",
  String(GITLEAKS_LEAK_EXIT),
];

export function runSecretScan({ run = defaultRun } = {}) {
  const gitleaks = toolPath("gitleaks", "GITLEAKS_BIN");
  const scan = (label, args, expect) => {
    const outcome = interpretGitleaks(run(gitleaks, [...args, ...COMMON]));
    return { label, ...outcome, pass: outcome.state === expect };
  };
  const hasCommits = run("git", ["rev-parse", "--verify", "--quiet", "HEAD"]).status === 0;
  const result = {
    tool: "gitleaks",
    workingTree: scan("working tree", ["dir", ".", "--config", ".gitleaks.toml"], "clean"),
    history: hasCommits
      ? scan("git history", ["git", ".", "--config", ".gitleaks.toml"], "clean")
      : { label: "git history", state: "error", count: null, detail: "no commits yet", pass: false },
    negativeControl: scan(
      "negative control, fixture with a synthetic key",
      ["dir", "test/fixtures/leaked-secret", "--config", "test/fixtures/leaked-secret/gitleaks.toml"],
      "findings",
    ),
  };
  result.pass = result.workingTree.pass && result.history.pass && result.negativeControl.pass;
  return result;
}

export function renderSecretScan(r) {
  const line = (part) =>
    `  ${part.state === "error" ? "ERROR" : mark(part.pass)}  ${part.label}: ${part.detail}${part.rules?.length ? ` [${part.rules.join(", ")}]` : ""}`;
  return ["Secret scan (gitleaks)", line(r.workingTree), line(r.history), line(r.negativeControl), r.pass ? "Result: PASS" : "Result: FAIL"].join(
    "\n",
  );
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  finish(runSecretScan(), renderSecretScan);
}
