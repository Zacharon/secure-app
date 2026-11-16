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
// gitleaks is looked up on PATH. Set GITLEAKS_BIN to use a specific binary.

import { finish, mark, missingToolMessage, run, toolPath } from "./lib/cli.mjs";

const gitleaks = toolPath("gitleaks", "GITLEAKS_BIN");
const common = ["--no-banner", "--no-color", "--redact", "--report-format", "json", "--report-path", "-", "--exit-code", "1"];

function scan(label, args) {
  const result = run(gitleaks, [...args, ...common]);
  if (result.missing) {
    return { label, ran: false, findings: null, error: missingToolMessage("gitleaks", "GITLEAKS_BIN") };
  }
  try {
    const findings = JSON.parse(result.stdout || "[]");
    return {
      label,
      ran: true,
      findings: findings.length,
      rules: [...new Set(findings.map((finding) => finding.RuleID))].sort(),
      files: [...new Set(findings.map((finding) => finding.File))].sort(),
    };
  } catch {
    return { label, ran: false, findings: null, error: result.stderr.trim().slice(-400) };
  }
}

const hasCommits = run("git", ["rev-parse", "--verify", "--quiet", "HEAD"]).status === 0;
const tree = scan("working tree", ["dir", ".", "--config", ".gitleaks.toml"]);
const history = hasCommits
  ? scan("git history", ["git", ".", "--config", ".gitleaks.toml"])
  : { label: "git history", ran: false, findings: null, error: "no commits yet" };
const fixture = scan("negative control, fixture with a synthetic key", [
  "dir",
  "test/fixtures/leaked-secret",
  "--config",
  "test/fixtures/leaked-secret/gitleaks.toml",
]);

const result = {
  tool: "gitleaks",
  workingTree: { ...tree, pass: tree.ran && tree.findings === 0 },
  history: { ...history, pass: history.ran && history.findings === 0 },
  negativeControl: { ...fixture, pass: fixture.ran && fixture.findings > 0 },
};
result.pass = result.workingTree.pass && result.history.pass && result.negativeControl.pass;

finish(result, (r) => {
  const line = (part) =>
    `  ${mark(part.pass)}  ${part.label}: ${part.ran ? `${part.findings} finding(s)${part.findings ? ` [${part.rules.join(", ")}]` : ""}` : part.error}`;
  return [
    "Secret scan (gitleaks)",
    line(r.workingTree),
    line(r.history),
    line(r.negativeControl),
    r.pass ? "Result: PASS" : "Result: FAIL",
  ].join("\n");
});
