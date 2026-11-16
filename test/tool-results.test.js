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
const counts = (total, critical = 0) =>
  JSON.stringify({ metadata: { vulnerabilities: { info: 0, low: total - critical, moderate: 0, high: 0, critical, total } } });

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
