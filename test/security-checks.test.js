// The checks behind the committed report must all pass, and the report's
// shape must stay honest: every check has both observations and every
// evidence path exists.

import assert from "node:assert/strict";
import { access } from "node:fs/promises";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { SDLC_PHASES, runSecurityChecks } from "../scripts/security-checks.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("every security check passes, with its control", async () => {
  const results = await runSecurityChecks();
  assert.ok(results.length >= 20);
  assert.equal(new Set(results.map((check) => check.id)).size, results.length);
  for (const check of results) {
    assert.equal(check.blocked.pass, true, `${check.id} blocked: ${check.blocked.detail}`);
    assert.equal(check.control.pass, true, `${check.id} control: ${check.control.detail}`);
    assert.equal(check.pass, true);
    assert.ok(SDLC_PHASES.includes(check.phase), `${check.id} phase`);
    assert.ok(check.blocked.detail.length > 20 && check.control.detail.length > 20);
    for (const file of check.evidence) {
      await access(path.join(ROOT, file));
    }
  }
});

test("check details are the same on every run", async () => {
  const first = JSON.stringify(await runSecurityChecks());
  const second = JSON.stringify(await runSecurityChecks());
  assert.equal(first, second);
  assert.equal(first.includes(ROOT), false, "no absolute path in the report");
});
