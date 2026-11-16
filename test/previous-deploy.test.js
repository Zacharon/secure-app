// live-check --previous: what an earlier deploy's answer means.
// Round 3 of the cross-vendor review found a 429, a 500 and a JSON error with
// a space before the colon all reported as "gone". Round 4 found that a
// truncated JSON 404 still counted as "gone". There is now no "gone" at all
// until a deleted deploy's real answer has been observed: see
// classifyPreviousDeploy in scripts/live-check.mjs.

import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";

import { classifyPreviousDeploy, runLiveCheck } from "../scripts/live-check.mjs";
import { startLocalServer } from "../scripts/local-server.mjs";

const verdict = (status, body) => classifyPreviousDeploy(status, body).verdict;

test("200 with a ciphertext is live; 200 with anything else is unknown", () => {
  assert.equal(verdict(200, JSON.stringify({ v: 1, ciphertext: "abc", iv: "def" })), "live");
  assert.equal(verdict(200, "<html>a page</html>"), "unknown");
  assert.equal(verdict(200, JSON.stringify({ hello: "world" })), "unknown");
});

test("404: the API's own not_found is live; any other 404 is unknown, never gone", () => {
  assert.equal(verdict(404, JSON.stringify({ error: "not_found" })), "live");
  for (const body of ["Not Found - Request ID: 01ABC", "", "<!doctype html><title>Page not found</title>"]) {
    const result = classifyPreviousDeploy(404, body);
    assert.equal(result.verdict, "unknown", JSON.stringify(body));
    assert.match(result.reason, /not been observed/);
  }
});

test("429 and 5xx are unknown, whatever the body says", () => {
  for (const body of ["Too Many Requests", "", JSON.stringify({ error: "not_found" }), JSON.stringify({ error: "internal" })]) {
    assert.equal(verdict(429, body), "unknown", `429 ${body}`);
    assert.equal(verdict(500, body), "unknown", `500 ${body}`);
    assert.equal(verdict(503, body), "unknown", `503 ${body}`);
  }
});

test("whitespace-variant JSON is parsed, not pattern-matched", () => {
  for (const body of ['{"error" : "not_found"}', '{ "error":"not_found" }', '\n{\n  "error"\t :\n  "not_found"\n}\n']) {
    assert.equal(verdict(404, body), "live", JSON.stringify(body));
  }
  assert.equal(verdict(400, '{"error" : "invalid_request"}'), "live");
});

test("regression: malformed or foreign JSON is unknown, including a truncated 404", () => {
  assert.equal(verdict(404, '{"error":"not_found"'), "unknown", "a truncated body proves nothing");
  assert.equal(verdict(400, '{"error": "not_found"'), "unknown");
  assert.equal(verdict(400, '{"error": "made_up_code"}'), "unknown");
  assert.equal(verdict(400, '{"error": "not_found"}'), "unknown", "not_found always comes with 404");
  assert.equal(verdict(404, '["error", "not_found"]'), "unknown");
  assert.equal(verdict(404, "null"), "unknown");
  assert.equal(verdict(404, '{"error": 404}'), "unknown");
  assert.equal(verdict(404, '{"error": "toString"}'), "unknown", "inherited names are not error codes");
});

test("no input of any kind is ever classified as gone", () => {
  const statuses = [200, 204, 301, 400, 403, 404, 405, 410, 429, 500, 502];
  const bodies = ["", "Not Found", "{}", '{"error":"not_found"}', '{"error":"not_found"', "<html></html>"];
  for (const status of statuses) {
    for (const body of bodies) {
      assert.notEqual(verdict(status, body), "gone", `${status} ${body}`);
    }
  }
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

test("regression: the probe reports 429, 500, a plain 404 and a truncated 404 as unknown, and never passes", async () => {
  for (const [status, body] of [[429, "Too Many Requests"], [500, "Internal Error"], [404, "Not Found"], [404, '{"error":"not_found"']]) {
    const probe = await probeAgainst(status, body);
    assert.deepEqual([probe.state, probe.pass], ["unknown", false], `${status} ${body}`);
  }
});

test("the probe reports an API answer, including whitespace JSON, as live", async () => {
  const spaced = await probeAgainst(404, '{"error" : "not_found"}');
  assert.deepEqual([spaced.state, spaced.pass], ["live", false]);
  assert.match(spaced.detail, /still answers/);
});
