// The lint rules that ban HTML sinks and weak randomness are a gate, so they
// get a negative control too: the unsafe fixture must fail them.

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { ESLint } from "eslint";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const eslint = new ESLint({ cwd: ROOT });

// Lint text as if it were a browser file, so the real rules apply to it.
async function lintAsBrowserCode(source) {
  const [result] = await eslint.lintText(source, { filePath: path.join(ROOT, "public", "js", "candidate.js") });
  return result.messages.map((message) => message.ruleId);
}

test("negative control: the unsafe renderer fixture fails the lint rules", async () => {
  const source = await readFile(path.join(ROOT, "test", "fixtures", "unsafe-render.js"), "utf8");
  const rules = await lintAsBrowserCode(source);
  assert.equal(rules.filter((rule) => rule === "no-restricted-syntax").length, 2, rules.join(","));
});

test("each banned construct is flagged on its own", async () => {
  const cases = {
    'el.innerHTML = text;': "no-restricted-syntax",
    'el.insertAdjacentHTML("beforeend", text);': "no-restricted-syntax",
    'el.setAttribute("onclick", text);': "no-restricted-syntax",
    'document.write(text);': "no-restricted-properties",
    'const n = Math.random();\nexport { n };': "no-restricted-properties",
    'eval(text);': "no-eval",
    'setTimeout("run()", 1);': "no-implied-eval",
    'const f = new Function(text);\nexport { f };': "no-new-func",
  };
  for (const [snippet, rule] of Object.entries(cases)) {
    const source = `const el = document.body;\nconst text = location.hash;\n${snippet}\nexport { el, text };\n`;
    assert.ok((await lintAsBrowserCode(source)).includes(rule), `${snippet} should trigger ${rule}`);
  }
});

test("the real browser and server code passes", async () => {
  const results = await eslint.lintFiles(["public/js", "src", "netlify"]);
  const messages = results.flatMap((result) => result.messages.map((message) => `${path.basename(result.filePath)}: ${message.message}`));
  assert.deepEqual(messages, []);
  assert.ok(results.length >= 14);
});
