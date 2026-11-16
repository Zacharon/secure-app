// live-check --previous: what an earlier deploy's answer means. Round 3 of
// the cross-vendor review found that a 429, a 500 and a JSON error body with
// a space before the colon were all reported as "gone".

import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";

import { classifyPreviousDeploy, runLiveCheck } from "../scripts/live-check.mjs";
import { startLocalServer } from "../scripts/local-server.mjs";

test("200 with a ciphertext is live; 200 with anything else is unknown", () => {
  assert.equal(classifyPreviousDeploy(200, JSON.stringify({ v: 1, ciphertext: "abc", iv: "def" })), "live");
  assert.equal(classifyPreviousDeploy(200, "<html>a page</html>"), "unknown");
  assert.equal(classifyPreviousDeploy(200, JSON.stringify({ hello: "world" })), "unknown");
});

test("404: the API's own not_found is live; a plain not-found page is gone", () => {
  assert.equal(classifyPreviousDeploy(404, JSON.stringify({ error: "not_found" })), "live");
  assert.equal(classifyPreviousDeploy(404, "Not Found - Request ID: 01ABC"), "gone");
  assert.equal(classifyPreviousDeploy(404, ""), "gone");
  assert.equal(classifyPreviousDeploy(404, "<!doctype html><title>Page not found</title>"), "gone");
});

test("429 and 5xx are unknown, whatever the body says", () => {
  for (const body of ["Too Many Requests", "", JSON.stringify({ error: "not_found" }), JSON.stringify({ error: "internal" })]) {
    assert.equal(classifyPreviousDeploy(429, body), "unknown", `429 ${body}`);
    assert.equal(classifyPreviousDeploy(500, body), "unknown", `500 ${body}`);
    assert.equal(classifyPreviousDeploy(503, body), "unknown", `503 ${body}`);
  }
});

test("whitespace-variant JSON is parsed, not pattern-matched", () => {
  for (const body of ['{"error" : "not_found"}', '{ "error":"not_found" }', '\n{\n  "error"\t :\n  "not_found"\n}\n']) {
    assert.equal(classifyPreviousDeploy(404, body), "live", JSON.stringify(body));
  }
  assert.equal(classifyPreviousDeploy(400, '{"error" : "invalid_request"}'), "live");
});

test("malformed or foreign JSON is unknown, never live", () => {
  assert.equal(classifyPreviousDeploy(404, '{"error": "not_found"'), "gone", "unparseable 404 body is treated as a plain page");
  assert.equal(classifyPreviousDeploy(400, '{"error": "not_found"'), "unknown");
  assert.equal(classifyPreviousDeploy(400, '{"error": "made_up_code"}'), "unknown");
  assert.equal(classifyPreviousDeploy(400, '{"error": "not_found"}'), "unknown", "not_found always comes with 404");
  assert.equal(classifyPreviousDeploy(404, '["error", "not_found"]'), "unknown");
  assert.equal(classifyPreviousDeploy(404, "null"), "unknown");
  assert.equal(classifyPreviousDeploy(404, '{"error": 404}'), "unknown");
  assert.equal(classifyPreviousDeploy(404, '{"error": "toString"}'), "unknown", "inherited names are not error codes");
});

// The whole probe over real HTTP, against a fake earlier deploy.
async function probeAgainst(status, body) {
  const fake = createServer((request, response) => {
    response.writeHead(status, { "content-type": "text/plain" });
    response.end(body);
  });
  await new Promise((resolve) => fake.listen(0, "127.0.0.1", resolve));
  const current = await startLocalServer({ mode: "memory", log: () => {} });
  try {
    const result = await runLiveCheck(current.url, { readers: 1, previousUrl: `http://127.0.0.1:${fake.address().port}` });
    return result.checks.find((check) => check.name === "previous deploy");
  } finally {
    await current.close();
    await new Promise((resolve) => fake.close(resolve));
  }
}

test("regression: the probe reports 429 and 500 as unknown and a whitespace JSON error as live", async () => {
  const limited = await probeAgainst(429, "Too Many Requests");
  assert.deepEqual([limited.state, limited.pass], ["unknown", false]);
  const failing = await probeAgainst(500, "Internal Error");
  assert.deepEqual([failing.state, failing.pass], ["unknown", false]);
  const spaced = await probeAgainst(404, '{"error" : "not_found"}');
  assert.deepEqual([spaced.state, spaced.pass], ["live", false]);
  assert.match(spaced.detail, /still answers/);
});

test("control: a plain 404 from a deleted deploy is gone, and the probe passes", async () => {
  const gone = await probeAgainst(404, "Not Found");
  assert.deepEqual([gone.state, gone.pass], ["gone", true]);
});
