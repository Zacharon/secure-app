#!/usr/bin/env node
// Lint the GitHub Actions workflows with actionlint, with a negative control.
//
//   node scripts/lint-workflows.mjs [--json]
//
// 1. Every file in .github/workflows must pass.
// 2. A fixture workflow with real mistakes must fail.
//
// A lint counts as clean only if actionlint exits 0 and prints an empty JSON
// list. Exit 2 (bad option), 3 (fatal), a signal or a missing list is an
// ERROR and fails the gate (scripts/lib/tool-results.mjs).
//
// actionlint is looked up on PATH. Set ACTIONLINT_BIN to use a specific
// binary. Its optional shellcheck and pyflakes passes are switched off so the
// result is the same on a machine that has those tools and one that does not.

import { readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ROOT, finish, mark, run as defaultRun, toolPath } from "./lib/cli.mjs";
import { interpretActionlint } from "./lib/tool-results.mjs";

const WORKFLOW_DIR = ".github/workflows";
const FIXTURE = "test/fixtures/bad-workflow/invalid.yml";

export function runWorkflowLint({ run = defaultRun } = {}) {
  const actionlint = toolPath("actionlint", "ACTIONLINT_BIN");
  const lint = (label, files, expect) => {
    if (files.length === 0) {
      return { label, files, state: "error", count: null, detail: "no workflow files found", pass: false };
    }
    const outcome = interpretActionlint(run(actionlint, ["-no-color", "-shellcheck=", "-pyflakes=", "-format", "{{json .}}", ...files]));
    return { label, files, ...outcome, pass: outcome.state === expect };
  };
  const workflows = readdirSync(path.join(ROOT, WORKFLOW_DIR))
    .filter((file) => /\.ya?ml$/.test(file))
    .sort()
    .map((file) => `${WORKFLOW_DIR}/${file}`);
  const result = {
    tool: "actionlint",
    workflows: lint("workflows", workflows, "clean"),
    negativeControl: lint("negative control, fixture workflow with mistakes", [FIXTURE], "findings"),
  };
  result.pass = result.workflows.pass && result.negativeControl.pass;
  return result;
}

export function renderWorkflowLint(r) {
  const line = (part) => `  ${part.state === "error" ? "ERROR" : mark(part.pass)}  ${part.label}: ${part.detail} in ${part.files.join(", ")}`;
  return [
    "Workflow lint (actionlint)",
    line(r.workflows),
    ...(r.workflows.state === "findings" ? r.workflows.messages.map((message) => `        ${message}`) : []),
    line(r.negativeControl),
    r.pass ? "Result: PASS" : "Result: FAIL",
  ].join("\n");
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  finish(runWorkflowLint(), renderWorkflowLint);
}
