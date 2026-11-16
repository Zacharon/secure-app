// What a scanner's exit status and output mean. A gate may treat a run as
// clean only when the tool says so in both ways: the documented success exit
// and a well-formed, empty report. Anything else is an ERROR, never a pass.
//
// Each function takes the object returned by run() in ./cli.mjs and returns
//   { state: "clean" | "findings" | "error", count, detail }

// gitleaks exits 1 on a fatal error, so the scripts ask it to use this exit
// for "leaks found" instead. Otherwise the two could not be told apart.
export const GITLEAKS_LEAK_EXIT = 42;

function processProblem(result, tool, envVar) {
  if (result.missing) {
    return `${tool} was not found on PATH. Install it, or set ${envVar} to the full path of the executable.`;
  }
  if (result.error) {
    return `${tool} could not be started: ${result.error}`;
  }
  if (result.signal) {
    return `${tool} was stopped by signal ${result.signal}`;
  }
  if (result.status === null || result.status === undefined) {
    return `${tool} returned no exit status`;
  }
  return null;
}

function parseJson(text) {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false, value: undefined };
  }
}

const error = (detail) => ({ state: "error", count: null, detail });
const tail = (result) => (result.stderr || result.stdout || "").trim().slice(-300);

/**
 * gitleaks with `--report-format json --report-path - --exit-code 42`.
 * Exit 0 with `[]` is clean. Exit 42 with a non-empty array is findings.
 */
export function interpretGitleaks(result) {
  const problem = processProblem(result, "gitleaks", "GITLEAKS_BIN");
  if (problem) {
    return error(problem);
  }
  if (result.status !== 0 && result.status !== GITLEAKS_LEAK_EXIT) {
    return error(`gitleaks exited with status ${result.status}: ${tail(result)}`);
  }
  const report = parseJson(result.stdout);
  if (!report.ok || !Array.isArray(report.value) || report.value.some((item) => typeof item?.RuleID !== "string")) {
    return error(`gitleaks exited with status ${result.status} but did not write a JSON findings report`);
  }
  const count = report.value.length;
  if (result.status === 0 && count === 0) {
    return { state: "clean", count, detail: "0 findings" };
  }
  if (result.status === GITLEAKS_LEAK_EXIT && count > 0) {
    return {
      state: "findings",
      count,
      detail: `${count} finding(s)`,
      rules: [...new Set(report.value.map((item) => item.RuleID))].sort(),
      files: [...new Set(report.value.map((item) => item.File))].sort(),
    };
  }
  return error(`gitleaks exit status ${result.status} does not agree with its report of ${count} finding(s)`);
}

/**
 * actionlint with `-format '{{json .}}'`. Documented exits: 0 no problems,
 * 1 problems found, 2 bad command-line option, 3 fatal error.
 */
export function interpretActionlint(result) {
  const problem = processProblem(result, "actionlint", "ACTIONLINT_BIN");
  if (problem) {
    return error(problem);
  }
  if (result.status !== 0 && result.status !== 1) {
    return error(`actionlint exited with status ${result.status}: ${tail(result)}`);
  }
  const report = parseJson(result.stdout);
  if (!report.ok || !Array.isArray(report.value) || report.value.some((item) => typeof item?.message !== "string")) {
    return error(`actionlint exited with status ${result.status} but did not write a JSON error list`);
  }
  const count = report.value.length;
  if (result.status === 0 && count === 0) {
    return { state: "clean", count, detail: "0 errors", messages: [] };
  }
  if (result.status === 1 && count > 0) {
    return {
      state: "findings",
      count,
      detail: `${count} error(s)`,
      messages: report.value.map((item) => `${String(item.filepath).split("\\").join("/")}:${item.line}: ${item.message}`),
    };
  }
  return error(`actionlint exit status ${result.status} does not agree with its list of ${count} error(s)`);
}

const SEVERITIES = ["info", "low", "moderate", "high", "critical", "total"];

/**
 * `npm audit --json --audit-level=info`. Exit 0 means no advisory at all,
 * exit 1 means at least one. A report that carries an `error` field, or lacks
 * the counts, is an ERROR whatever the exit status.
 */
export function interpretNpmAudit(result) {
  const problem = processProblem(result, "npm", "PATH");
  if (problem) {
    return error(problem);
  }
  const report = parseJson(result.stdout);
  const counts = report.value?.metadata?.vulnerabilities;
  if (!report.ok || report.value?.error || !counts || SEVERITIES.some((name) => !Number.isInteger(counts[name]))) {
    const reason = report.value?.error?.summary ?? report.value?.error?.code ?? tail(result);
    return error(`npm audit did not return a report (status ${result.status}): ${reason}`);
  }
  const blocking = counts.high + counts.critical;
  if (result.status === 0 && counts.total === 0) {
    return { state: "clean", count: 0, counts, blocking, detail: "no advisories" };
  }
  if (result.status === 1 && counts.total > 0) {
    return { state: "findings", count: counts.total, counts, blocking, detail: `${counts.total} advisories` };
  }
  return error(`npm audit exit status ${result.status} does not agree with its report of ${counts.total} advisories`);
}
