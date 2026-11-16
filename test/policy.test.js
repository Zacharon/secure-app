// Config checks. Each one reads the real committed file, and each has a
// fixture it must reject.

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { headersForPath, parseHeadersFile } from "../scripts/lib/headers-file.mjs";
import {
  checkApiFunctionConfig,
  checkHeaderPolicy,
  checkHtml,
  checkReadmeStatus,
  checkRuleset,
  checkSecurityTxt,
  checkServedOrigins,
  checkWorkflow,
  parseCsp,
  workflowCheckNames,
} from "../scripts/lib/policy.mjs";
import { NON_PRODUCTION_STORE_NAME, STORE_NAME, storeNameForContext } from "../src/server/store.js";
import { config as createConfig } from "../netlify/functions/create.mjs";
import { config as revealConfig } from "../netlify/functions/reveal.mjs";
import { config as sweepConfig } from "../netlify/functions/sweep.mjs";
import { config as badConfig } from "./fixtures/bad-function-config.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (relative) => readFile(path.join(ROOT, relative), "utf8");

test("the real _headers file gives every path the full header set", async () => {
  const rules = parseHeadersFile(await read("public/_headers"));
  for (const pathname of ["/", "/s/", "/js/main-reveal.js", "/css/app.css", "/favicon.svg", "/.well-known/security.txt", "/anything/else"]) {
    assert.deepEqual(checkHeaderPolicy(headersForPath(rules, pathname), "static"), [], pathname);
  }
});

test("the real CSP allows this site only, and nothing inline", async () => {
  const rules = parseHeadersFile(await read("public/_headers"));
  const csp = parseCsp(headersForPath(rules, "/").get("content-security-policy"));
  assert.deepEqual(csp.get("default-src"), ["'none'"]);
  assert.deepEqual(csp.get("script-src"), ["'self'"]);
  assert.deepEqual(csp.get("style-src"), ["'self'"]);
  assert.deepEqual(csp.get("frame-ancestors"), ["'none'"]);
  for (const sources of csp.values()) {
    for (const source of sources) {
      assert.ok(source === "'self'" || source === "'none'", source);
    }
  }
});

test("negative control: the fixture _headers file is rejected, violation by violation", async () => {
  const rules = parseHeadersFile(await read("test/fixtures/bad-headers/_headers"));
  const problems = checkHeaderPolicy(headersForPath(rules, "/"), "static");
  for (const expected of [
    /default-src is "'self'"/,
    /script-src allows 'unsafe-inline'/,
    /script-src allows https:\/\/cdn\.example\.com/,
    /style-src allows 'unsafe-inline'/,
    /no frame-ancestors/,
    /strict-transport-security is missing/,
    /referrer-policy is "strict-origin-when-cross-origin"/,
    /x-content-type-options is missing/,
    /cache-control does not include no-store/,
  ]) {
    assert.ok(problems.some((problem) => expected.test(problem)), `expected a violation matching ${expected}`);
  }
});

test("single weaknesses in a header set are each caught", async () => {
  const rules = parseHeadersFile(await read("public/_headers"));
  const good = headersForPath(rules, "/");
  const variants = {
    "content-security-policy": good.get("content-security-policy").replace("script-src 'self'", "script-src 'self' 'unsafe-eval'"),
    "strict-transport-security": "max-age=300",
    "x-frame-options": "SAMEORIGIN",
    "cache-control": "public, max-age=60",
  };
  for (const [name, value] of Object.entries(variants)) {
    const weakened = new Map(good);
    weakened.set(name, value);
    assert.ok(checkHeaderPolicy(weakened, "static").length > 0, name);
    const removed = new Map(good);
    removed.delete(name);
    assert.ok(checkHeaderPolicy(removed, "static").length > 0, `${name} removed`);
  }
});

test("the _headers reader handles comments, several rules and repeated names", () => {
  const rules = parseHeadersFile("# comment\n/*\n  X-One: a\n  X-One: b\n\n/s/*\n  X-Two: c\n");
  assert.deepEqual([...headersForPath(rules, "/s/")], [["x-one", "a, b"], ["x-two", "c"]]);
  assert.deepEqual([...headersForPath(rules, "/")], [["x-one", "a, b"]]);
  assert.throws(() => parseHeadersFile("  X-Orphan: 1\n"), /cannot read line/);
});

test("the real pages have no inline code and load nothing from elsewhere", async () => {
  for (const page of ["public/index.html", "public/s/index.html", "public/404.html"]) {
    assert.deepEqual(checkHtml(await read(page)), [], page);
  }
});

test("negative control: the fixture page is rejected", async () => {
  const problems = checkHtml(await read("test/fixtures/bad-html/inline-script.html"));
  for (const expected of ["inline <script>", "script from another origin: https://cdn.example.com/widget.js", "inline <style>", "inline event handler: onload", "inline style attribute"]) {
    assert.ok(problems.includes(expected), expected);
  }
  assert.ok(checkHtml('<a href="javascript:alert(1)">x</a>').length > 0);
  assert.ok(checkHtml('<img src="//tracker.example/p.gif">').length > 0);
  assert.ok(checkHtml('<iframe src="/s/"></iframe>').length > 0);
});

test("the real function configs are POST-only, path-bound and rate limited per IP", () => {
  assert.deepEqual(checkApiFunctionConfig(createConfig), []);
  assert.deepEqual(checkApiFunctionConfig(revealConfig), []);
  assert.equal(sweepConfig.path, undefined);
  assert.equal(sweepConfig.schedule, "@hourly");
  // Netlify's free plan allows two rate-limit rules per project.
  assert.equal([createConfig, revealConfig, sweepConfig].filter((config) => config.rateLimit).length, 2);
});

test("negative control: a function config without limits is rejected", () => {
  const problems = checkApiFunctionConfig(badConfig);
  assert.deepEqual(problems, ["path is not a single /api/ path", "method is not limited to POST", "no rateLimit"]);
  assert.ok(checkApiFunctionConfig({ ...createConfig, rateLimit: { ...createConfig.rateLimit, aggregateBy: ["domain"] } }).length > 0);
  assert.ok(checkApiFunctionConfig({ ...createConfig, rateLimit: { ...createConfig.rateLimit, windowLimit: 100000 } }).length > 0);
  assert.ok(checkApiFunctionConfig({ ...createConfig, rateLimit: { ...createConfig.rateLimit, action: "rewrite" } }).length > 0);
});

test("the real workflow is pinned and read-only", async () => {
  const text = await read(".github/workflows/ci.yml");
  assert.deepEqual(checkWorkflow(text), []);
  const pins = [...text.matchAll(/uses:\s*(\S+)@([0-9a-f]{40})\s+#\s*v\d+\.\d+\.\d+/g)];
  assert.equal(pins.length, (text.match(/uses:/g) ?? []).length, "every pin carries its version in a comment");
});

test("negative control: the fixture workflow is rejected", async () => {
  assert.deepEqual(checkWorkflow(await read("test/fixtures/bad-workflow/unpinned.yml")), [
    "no top-level permissions block",
    "uses the pull_request_target trigger",
    "action not pinned to a commit SHA: actions/checkout@v4",
  ]);
  const shortSha = "name: x\npermissions:\n  contents: read\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@3d3c42e\n";
  assert.deepEqual(checkWorkflow(shortSha), ["action not pinned to a commit SHA: actions/checkout@3d3c42e"]);
  const wide = "name: x\npermissions:\n  contents: write\n";
  assert.equal(checkWorkflow(wide).length, 1);
});

test("security.txt is valid and SECURITY.md agrees with it", async () => {
  const securityTxt = await read("public/.well-known/security.txt");
  assert.deepEqual(checkSecurityTxt(securityTxt, Date.now()), []);
  const contact = /^Contact:\s*(\S+)/m.exec(securityTxt)[1];
  assert.match(contact, /^https:\/\/github\.com\/[\w-]+\/[\w-]+\/security\/advisories\/new$/);
  assert.ok((await read("SECURITY.md")).includes(contact));
});

test("negative control: a bad security.txt is rejected", async () => {
  const problems = checkSecurityTxt(await read("test/fixtures/bad-security.txt"), Date.now());
  assert.deepEqual(problems, ["Contact is not an https URL: mailto:security-team", "contains an email address", "Expires is in the past"]);
  const real = await read("public/.well-known/security.txt");
  assert.ok(checkSecurityTxt(`${real}Script: https://cdn.example/x.js
`, Date.now()).includes("unknown field: script"));
  assert.ok(checkSecurityTxt(`${real}Canonical: http://plain.example/.well-known/security.txt
`, Date.now()).length > 0);
  assert.ok(checkSecurityTxt(`${real}Canonical: https://burn-note.example/elsewhere.txt
`, Date.now()).length > 0);
  assert.ok(checkSecurityTxt(`# see https://somewhere.example
${real}`, Date.now()).includes("a comment contains a URL"));
  const address = ["someone", "example.invalid"].join("@");
  assert.ok(checkSecurityTxt(`Contact: https://example.invalid/report\nExpires: 2999-01-01T00:00:00Z\n# ${address}\n`, Date.now()).includes("contains an email address"));
  assert.deepEqual(checkSecurityTxt("Contact: https://example.invalid/report\n", Date.now()), ["needs exactly one valid Expires field"]);
  // The real file starts failing on the day it expires.
  assert.deepEqual(checkSecurityTxt(real, Date.UTC(2100, 0, 1)), ["Expires is in the past"]);
});

// Round 2 of the review: the owner's documented post-deploy edits must pass,
// and half-done or hostile versions of them must not.

test("the post-deploy security.txt, with the Canonical line docs/deploy.md asks for, passes both checks", async () => {
  const real = await read("public/.well-known/security.txt");
  const deployed = `${real}Canonical: https://burn-note.example.org/.well-known/security.txt
`;
  assert.deepEqual(checkSecurityTxt(deployed, Date.now()), []);
  assert.deepEqual(checkServedOrigins(".well-known/security.txt", deployed), []);
});

test("served files may name no other origin, apart from the SVG namespace", async () => {
  assert.deepEqual(checkServedOrigins("favicon.svg", await read("public/favicon.svg")), []);
  assert.equal(checkServedOrigins("favicon.svg", '<svg xmlns="http://www.w3.org/2000/svg"><image href="https://x.example/a.png"/></svg>').length, 1);
  assert.equal(checkServedOrigins("js/app.js", 'fetch("https://tracker.example/c")').length, 1);
  assert.deepEqual(checkServedOrigins("js/app.js", 'fetch("/api/secrets")'), []);
});

test("README status markers: the committed README is consistent", async () => {
  assert.deepEqual(checkReadmeStatus(await read("README.md")), []);
});

// The transition cases start from a fixed synthetic README, not the real one,
// so they keep testing the same edits after the owner has deployed.
const SYNTHETIC_README = [
  "# Example",
  "",
  "<!-- deployment-status: not-deployed -->",
  "<!-- ci-status: not-run -->",
  "",
  "| | |",
  "|---|---|",
  "| Live URL | **Not deployed yet.** Deploying is the owner's decision |",
  "| CI | The workflow is **not yet run on GitHub** |",
  "",
].join("\n");

test("README status markers: the owner's post-deploy edit passes and a half-done one fails", () => {
  const readme = SYNTHETIC_README;
  assert.deepEqual(checkReadmeStatus(readme), [], "the starting point is consistent");
  const url = "https://burn-note-demo.netlify.app";
  const marker = (text) => text.replace("<!-- deployment-status: not-deployed -->", `<!-- deployment-status: deployed ${url} -->`);
  const row = (text) => text.replace(/\*\*Not deployed yet\.\*\*[^|]*/, `${url} `);
  assert.deepEqual(checkReadmeStatus(row(marker(readme))), [], "the full edit passes");
  assert.ok(checkReadmeStatus(marker(readme)).length >= 1, "marker changed but the text still says not deployed");
  assert.ok(checkReadmeStatus(row(readme)).length >= 1, "URL added but the marker still says not deployed");
  assert.ok(checkReadmeStatus(row(marker(readme)).replace(url + " ", "somewhere ")).length >= 1, "marker URL missing from the text");

  const ciMarker = (text) => text.replace("<!-- ci-status: not-run -->", "<!-- ci-status: run -->");
  const ciText = (text) => text.split("not yet run on GitHub").join("run on GitHub");
  assert.deepEqual(checkReadmeStatus(ciText(ciMarker(readme))), [], "the full CI edit passes");
  assert.ok(checkReadmeStatus(ciMarker(readme)).length >= 1, "CI marker changed but the text still says not run");
  assert.ok(checkReadmeStatus(ciText(readme)).length >= 1, "text changed but the CI marker still says not run");
  assert.ok(checkReadmeStatus(`${readme}![ci](https://img.shields.io/badge/ci-passing-green)\n`).includes("the README shows a badge"));
  assert.ok(checkReadmeStatus(readme.replace("<!-- deployment-status: not-deployed -->", "")).includes("no deployment-status marker"));
});

test("the committed ruleset requires exactly the workflow's job, by the name Actions reports", async () => {
  const workflow = await read(".github/workflows/ci.yml");
  assert.deepEqual(workflowCheckNames(workflow), ["verify"]);
  const ruleset = JSON.parse(await read(".github/rulesets/main.json"));
  assert.deepEqual(checkRuleset(ruleset, [workflow]), []);
  // Renaming the job without updating the ruleset is caught.
  assert.deepEqual(checkRuleset(ruleset, [workflow.replace(/^ {2}verify:/m, "  test:")]), [
    "requires a check no workflow job reports: verify",
    "does not require the workflow job: test",
  ]);
  // A job with a display name reports that name.
  const named = ["jobs:", "  verify:", "    name: Tests and scans", "    runs-on: ubuntu-latest", ""].join("\n");
  assert.deepEqual(workflowCheckNames(named), ["Tests and scans"]);
});

test("negative control: the fixture ruleset is rejected", async () => {
  const problems = checkRuleset(JSON.parse(await read("test/fixtures/bad-ruleset/main.json")), [await read(".github/workflows/ci.yml")]);
  for (const expected of ["enforcement is not active", "has bypass actors", "no pull_request rule", "requires a check no workflow job reports: build"]) {
    assert.ok(problems.includes(expected), expected);
  }
});

test("only the production deploy context uses the production store", async () => {
  assert.equal(storeNameForContext("production"), STORE_NAME);
  for (const context of ["deploy-preview", "branch-deploy", "dev", "", undefined, null, "Production", "production "]) {
    assert.equal(storeNameForContext(context), NON_PRODUCTION_STORE_NAME, String(context));
  }
  for (const name of ["create", "reveal", "sweep"]) {
    const source = await read(`netlify/functions/${name}.mjs`);
    assert.ok(source.includes("getStore({ name: storeNameForContext(context?.deploy?.context)"), name);
  }
});
