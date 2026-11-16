#!/usr/bin/env node
// Dependency audit with a negative control.
//
//   node scripts/audit-deps.mjs [--json]
//
// 1. `npm audit` on this project's lockfile must report no high or critical
//    advisory.
// 2. `npm audit` on a fixture lockfile that pins a release with a published
//    critical advisory must report it. If it does not, the audit is not
//    working and a clean result in step 1 means nothing.
//
// A result counts only if npm's exit status and its JSON report agree. A
// network error, an error report, a signal or an exit status that contradicts
// the counts is an ERROR and fails the gate (scripts/lib/tool-results.mjs).
//
// Needs network access to the npm registry. Moderate and low advisories are
// reported but do not fail the gate.

import { cp, mkdir, rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ROOT, finish, mark, runNpm as defaultRunNpm } from "./lib/cli.mjs";
import { interpretNpmAudit } from "./lib/tool-results.mjs";

const FIXTURE_DIR = path.join(ROOT, "test", "fixtures", "vulnerable-deps");
const AUDIT_ARGS = ["audit", "--json", "--audit-level=info"];

async function withFixture(action) {
  // The fixture files are stored under other names so that tools which look
  // for package-lock.json do not treat them as this project's dependencies.
  const workDir = path.join(ROOT, ".tmp", "audit-fixture");
  await rm(workDir, { recursive: true, force: true });
  await mkdir(workDir, { recursive: true });
  await cp(path.join(FIXTURE_DIR, "package.fixture.json"), path.join(workDir, "package.json"));
  await cp(path.join(FIXTURE_DIR, "package-lock.fixture.json"), path.join(workDir, "package-lock.json"));
  try {
    return action(workDir);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
}

export async function runDependencyAudit({ runNpm = defaultRunNpm } = {}) {
  const project = interpretNpmAudit(runNpm(AUDIT_ARGS, { cwd: ROOT }));
  const fixture = await withFixture((cwd) => interpretNpmAudit(runNpm(AUDIT_ARGS, { cwd })));
  const result = {
    tool: "npm audit",
    project: { ...project, pass: project.state !== "error" && project.blocking === 0 },
    negativeControl: { ...fixture, pass: fixture.state === "findings" && fixture.blocking > 0 },
  };
  result.pass = result.project.pass && result.negativeControl.pass;
  return result;
}

export function renderDependencyAudit(r) {
  const describe = (part) =>
    part.state === "error"
      ? part.detail
      : `critical ${part.counts.critical}, high ${part.counts.high}, moderate ${part.counts.moderate}, low ${part.counts.low}`;
  const flag = (part) => (part.state === "error" ? "ERROR" : mark(part.pass));
  return [
    "Dependency audit (npm audit, gate: no high or critical)",
    `  ${flag(r.project)}  this project's lockfile: ${describe(r.project)}`,
    `  ${flag(r.negativeControl)}  negative control, fixture lockfile with a known critical advisory: ${describe(r.negativeControl)}`,
    r.pass ? "Result: PASS" : "Result: FAIL",
  ].join("\n");
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  finish(await runDependencyAudit(), renderDependencyAudit);
}
