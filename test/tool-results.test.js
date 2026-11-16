// A scanner gate may pass only when the tool says "clean" both by its exit
// status and by a well-formed empty report. These tests feed the real gate
// code made-up tool results, including the failure the cross-vendor review
// found: the scan of the real project exits 2 with no output.

import assert from "node:assert/strict";
import { test } from "node:test";

import { runDependencyAudit } from "../scripts/audit-deps.mjs";
import { runWorkflowLint } from "../scripts/lint-workflows.mjs";
import { runSecretScan } from "../scripts/scan-secrets.mjs";
import {
  GITLEAKS_LEAK_EXIT,
  interpretActionlint,
  interpretGitleaks,
  interpretNpmAudit,
} from "../scripts/lib/tool-results.mjs";

const out = (status, stdout = "", extra = {}) => ({ status, stdout, stderr: "", signal: null, error: null, missing: false, ...extra });
const finding = JSON.stringify([{ RuleID: "generic-api-key", File: "x.env" }]);
const lintError = JSON.stringify([{ message: "runs-on is missing", filepath: "a.yml", line: 3 }]);
// An npm audit report of the supported shape (auditReportVersion 2), with one
// record per vulnerable package and counts that agree with the records.
function auditReport(total, critical = 0) {
  const vulnerabilities = {};
  for (let index = 0; index < total; index += 1) {
    vulnerabilities[`package-${index}`] = { name: `package-${index}`, severity: index < critical ? "critical" : "low" };
  }
  return {
    auditReportVersion: 2,
    vulnerabilities,
    metadata: { vulnerabilities: { info: 0, low: total - critical, moderate: 0, high: 0, critical, total } },
  };
}
const counts = (total, critical = 0) => JSON.stringify(auditReport(total, critical));

test("gitleaks: only exit 0 with [] is clean, only exit 42 with findings is findings", () => {
  assert.equal(interpretGitleaks(out(0, "[]")).state, "clean");
  assert.equal(interpretGitleaks(out(GITLEAKS_LEAK_EXIT, finding)).state, "findings");
  const errors = [
    out(2, ""),
    out(1, ""), // gitleaks' own exit for a fatal error
    out(1, finding), // exit 1 is not the leak exit these scripts ask for
    out(0, ""),
    out(0, "not json"),
    out(0, finding), // exit says clean, report says leaks
    out(GITLEAKS_LEAK_EXIT, "[]"), // exit says leaks, report says clean
    out(0, '{"oops":true}'),
    out(null, "", { signal: "SIGKILL" }),
    out(null, "", { error: "EACCES" }),
    out(null, "", { missing: true, error: "ENOENT" }),
  ];
  for (const result of errors) {
    assert.equal(interpretGitleaks(result).state, "error", JSON.stringify(result));
  }
});

test("actionlint: only exit 0 with [] is clean; exits 2 and 3 are errors", () => {
  assert.equal(interpretActionlint(out(0, "[]")).state, "clean");
  assert.equal(interpretActionlint(out(1, lintError)).state, "findings");
  for (const result of [out(2, ""), out(3, ""), out(0, ""), out(1, "[]"), out(0, lintError), out(1, "garbage"), out(null, "", { signal: "SIGTERM" })]) {
    assert.equal(interpretActionlint(result).state, "error", JSON.stringify(result));
  }
});

test("npm audit: exit status and counts must agree, and an error report is an error", () => {
  assert.equal(interpretNpmAudit(out(0, counts(0))).state, "clean");
  const found = interpretNpmAudit(out(1, counts(1, 1)));
  assert.equal(found.state, "findings");
  assert.equal(found.blocking, 1);
  for (const result of [
    out(1, JSON.stringify({ error: { code: "ENOTFOUND", summary: "registry unreachable" } })),
    out(0, counts(2)), // exit says clean, counts say otherwise
    out(1, counts(0)), // exit says found, counts say none
    out(0, ""),
    out(0, JSON.stringify({ metadata: {} })),
    out(null, "", { signal: "SIGKILL" }),
  ]) {
    assert.equal(interpretNpmAudit(result).state, "error", JSON.stringify(result));
  }
});

test("regression: npm audit is clean only with a complete report whose records agree with its counts", () => {
  const clean = auditReport(0);
  assert.equal(interpretNpmAudit(out(0, JSON.stringify(clean))).state, "clean");
  const variants = {
    "records missing": (report) => delete report.vulnerabilities,
    "records not an object": (report) => (report.vulnerabilities = []),
    "records present while every count is zero": (report) => (report.vulnerabilities = { leftpad: { severity: "high" } }),
    "negative count": (report) => Object.assign(report.metadata.vulnerabilities, { low: -1, info: 1 }),
    "fractional count": (report) => (report.metadata.vulnerabilities.low = 0.5),
    "count as text": (report) => (report.metadata.vulnerabilities.high = "0"),
    "unsafe integer count": (report) => (report.metadata.vulnerabilities.total = Number.MAX_SAFE_INTEGER + 1),
    "total not the sum": (report) => (report.metadata.vulnerabilities.total = 1),
    "unsupported report version": (report) => (report.auditReportVersion = 1),
    "report version missing": (report) => delete report.auditReportVersion,
    "counts missing": (report) => delete report.metadata,
  };
  for (const [name, change] of Object.entries(variants)) {
    const report = structuredClone(clean);
    change(report);
    assert.equal(interpretNpmAudit(out(0, JSON.stringify(report))).state, "error", name);
  }
});

test("regression: npm audit findings must agree with their records too", () => {
  assert.equal(interpretNpmAudit(out(1, counts(2, 1))).state, "findings");
  const wrongLevel = auditReport(2, 1);
  wrongLevel.vulnerabilities["package-1"].severity = "critical";
  assert.equal(interpretNpmAudit(out(1, JSON.stringify(wrongLevel))).state, "error", "records say 2 critical, counts say 1");
  const missingRecord = auditReport(2, 1);
  delete missingRecord.vulnerabilities["package-1"];
  assert.equal(interpretNpmAudit(out(1, JSON.stringify(missingRecord))).state, "error", "one record for a total of 2");
  const badSeverity = auditReport(1, 0);
  badSeverity.vulnerabilities["package-0"].severity = "severe";
  assert.equal(interpretNpmAudit(out(1, JSON.stringify(badSeverity))).state, "error");
});

// A runner that answers like the real tools, except that the scan of the real
// project fails the way the review stubbed it: exit 2, no output.
function runnerWhereTheRealScanFails() {
  return (command, args) => {
    const joined = args.join(" ");
    if (command === "git") {
      return out(0, "abc123\n");
    }
    if (joined.includes("test/fixtures/leaked-secret")) {
      return out(GITLEAKS_LEAK_EXIT, finding);
    }
    if (joined.includes("test/fixtures/bad-workflow")) {
      return out(1, lintError);
    }
    return out(2, "", { stderr: "fatal: stubbed" });
  };
}

test("regression: the secret-scan gate fails when the real scan exits 2, even with a working control", () => {
  const result = runSecretScan({ run: runnerWhereTheRealScanFails() });
  assert.equal(result.negativeControl.pass, true, "the control still works");
  assert.equal(result.workingTree.state, "error");
  assert.equal(result.history.state, "error");
  assert.equal(result.pass, false);
});

test("regression: the workflow-lint gate fails when the real lint exits 2, even with a working control", () => {
  const result = runWorkflowLint({ run: runnerWhereTheRealScanFails() });
  assert.equal(result.negativeControl.pass, true);
  assert.equal(result.workflows.state, "error");
  assert.equal(result.pass, false);
});

test("regression: the audit gate fails when npm audit cannot reach the registry", async () => {
  const fixtureFinds = (args, { cwd }) =>
    cwd.includes("audit-fixture") ? out(1, counts(1, 1)) : out(1, JSON.stringify({ error: { code: "ENOTFOUND", summary: "offline" } }));
  const result = await runDependencyAudit({ runNpm: fixtureFinds });
  assert.equal(result.negativeControl.pass, true);
  assert.equal(result.project.state, "error");
  assert.equal(result.pass, false);
});

test("control: with every tool answering normally, all three gates pass", async () => {
  const healthy = (command, args) => {
    const joined = args.join(" ");
    if (command === "git") {
      return out(0, "abc123\n");
    }
    if (joined.includes("test/fixtures/leaked-secret")) {
      return out(GITLEAKS_LEAK_EXIT, finding);
    }
    if (joined.includes("test/fixtures/bad-workflow")) {
      return out(1, lintError);
    }
    return out(0, "[]");
  };
  assert.equal(runSecretScan({ run: healthy }).pass, true);
  assert.equal(runWorkflowLint({ run: healthy }).pass, true);
  const audit = await runDependencyAudit({ runNpm: (args, { cwd }) => (cwd.includes("audit-fixture") ? out(1, counts(1, 1)) : out(0, counts(0))) });
  assert.equal(audit.pass, true);
});
