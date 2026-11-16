#!/usr/bin/env node
// Lint the GitHub Actions workflows with actionlint, with a negative control.
//
//   node scripts/lint-workflows.mjs [--json]
//
// 1. Every file in .github/workflows must pass.
// 2. A fixture workflow with real mistakes must fail.
//
// actionlint is looked up on PATH. Set ACTIONLINT_BIN to use a specific
// binary. Its optional shellcheck and pyflakes passes are switched off so the
// result is the same on a machine that has those tools and one that does not.

import { readdir } from "node:fs/promises";
import path from "node:path";

import { ROOT, finish, mark, missingToolMessage, run, toolPath } from "./lib/cli.mjs";

const actionlint = toolPath("actionlint", "ACTIONLINT_BIN");
const WORKFLOW_DIR = ".github/workflows";
const FIXTURE = "test/fixtures/bad-workflow/invalid.yml";

function lint(label, files) {
  const result = run(actionlint, ["-no-color", "-shellcheck=", "-pyflakes=", "-format", "{{json .}}", ...files]);
  if (result.missing) {
    return { label, ran: false, errors: null, error: missingToolMessage("actionlint", "ACTIONLINT_BIN") };
  }
  try {
    const errors = JSON.parse(result.stdout || "[]");
    return {
      label,
      ran: true,
      files,
      errors: errors.length,
      messages: errors.map((error) => `${error.filepath.split(path.sep).join("/")}:${error.line}: ${error.message}`),
    };
  } catch {
    return { label, ran: false, errors: null, error: (result.stderr || result.stdout).trim().slice(-400) };
  }
}

const workflows = (await readdir(path.join(ROOT, WORKFLOW_DIR)))
  .filter((file) => /\.ya?ml$/.test(file))
  .sort()
  .map((file) => `${WORKFLOW_DIR}/${file}`);
const real = lint("workflows", workflows);
const fixture = lint("negative control, fixture workflow with mistakes", [FIXTURE]);

const result = {
  tool: "actionlint",
  workflows: { ...real, pass: real.ran && workflows.length > 0 && real.errors === 0 },
  negativeControl: { ...fixture, pass: fixture.ran && fixture.errors > 0 },
};
result.pass = result.workflows.pass && result.negativeControl.pass;

finish(result, (r) => {
  const line = (part) => `  ${mark(part.pass)}  ${part.label}: ${part.ran ? `${part.errors} error(s) in ${part.files.join(", ")}` : part.error}`;
  return [
    "Workflow lint (actionlint)",
    line(r.workflows),
    ...(r.workflows.messages ?? []).map((message) => `        ${message}`),
    line(r.negativeControl),
    r.pass ? "Result: PASS" : "Result: FAIL",
  ].join("\n");
});
