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
// Needs network access to the npm registry. Moderate and low advisories are
// reported but do not fail the gate.

import { cp, mkdir, rm } from "node:fs/promises";
import path from "node:path";

import { ROOT, finish, mark, runNpm } from "./lib/cli.mjs";

const FIXTURE_DIR = path.join(ROOT, "test", "fixtures", "vulnerable-deps");

function audit(cwd) {
  const result = runNpm(["audit", "--json"], { cwd });
  try {
    const counts = JSON.parse(result.stdout).metadata.vulnerabilities;
    return { ran: true, counts, blocking: counts.high + counts.critical };
  } catch {
    return { ran: false, counts: null, blocking: null, error: (result.stderr || result.stdout).trim().slice(0, 400) };
  }
}

async function auditFixture() {
  // The fixture files are stored under other names so that tools which look
  // for package-lock.json do not treat them as this project's dependencies.
  const workDir = path.join(ROOT, ".tmp", "audit-fixture");
  await rm(workDir, { recursive: true, force: true });
  await mkdir(workDir, { recursive: true });
  await cp(path.join(FIXTURE_DIR, "package.fixture.json"), path.join(workDir, "package.json"));
  await cp(path.join(FIXTURE_DIR, "package-lock.fixture.json"), path.join(workDir, "package-lock.json"));
  try {
    return audit(workDir);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
}

const project = audit(ROOT);
const fixture = await auditFixture();
const result = {
  tool: "npm audit",
  project: { ...project, pass: project.ran && project.blocking === 0 },
  negativeControl: { ...fixture, pass: fixture.ran && fixture.blocking > 0 },
};
result.pass = result.project.pass && result.negativeControl.pass;

finish(result, (r) => {
  const describe = (part) =>
    part.ran
      ? `critical ${part.counts.critical}, high ${part.counts.high}, moderate ${part.counts.moderate}, low ${part.counts.low}`
      : `npm audit did not return a report: ${part.error}`;
  return [
    "Dependency audit (npm audit, gate: no high or critical)",
    `  ${mark(r.project.pass)}  this project's lockfile: ${describe(r.project)}`,
    `  ${mark(r.negativeControl.pass)}  negative control, fixture lockfile with a known critical advisory: ${describe(r.negativeControl)}`,
    r.pass ? "Result: PASS" : "Result: FAIL",
  ].join("\n");
});
