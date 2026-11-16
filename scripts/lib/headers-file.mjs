// Reader for Netlify's `_headers` file format: a path line, then indented
// "Name: value" lines. Lines starting with "#" are comments.
//
// This is this project's own reader, used by the tests and the local server.
// Netlify uses its own. Path matching here covers only what public/_headers
// uses: exact paths and a trailing "*".

export function parseHeadersFile(text) {
  const rules = [];
  let current = null;
  for (const rawLine of text.split(/\r?\n/)) {
    if (rawLine.trim() === "" || rawLine.trim().startsWith("#")) {
      continue;
    }
    if (!/^\s/.test(rawLine)) {
      current = { path: rawLine.trim(), headers: [] };
      rules.push(current);
      continue;
    }
    const separator = rawLine.indexOf(":");
    if (current === null || separator === -1) {
      throw new Error(`_headers: cannot read line: ${rawLine.trim()}`);
    }
    current.headers.push([rawLine.slice(0, separator).trim().toLowerCase(), rawLine.slice(separator + 1).trim()]);
  }
  return rules;
}

function matches(rulePath, pathname) {
  return rulePath.endsWith("*") ? pathname.startsWith(rulePath.slice(0, -1)) : rulePath === pathname;
}

/** Headers that apply to `pathname`, as a Map of lower-case name to value. */
export function headersForPath(rules, pathname) {
  const result = new Map();
  for (const rule of rules) {
    if (!matches(rule.path, pathname)) {
      continue;
    }
    for (const [name, value] of rule.headers) {
      result.set(name, result.has(name) ? `${result.get(name)}, ${value}` : value);
    }
  }
  return result;
}
