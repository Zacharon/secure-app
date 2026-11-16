import js from "@eslint/js";
import globals from "globals";

// Rules that keep whole classes of bug out of the code, not style rules.
const banned = {
  "no-eval": "error",
  "no-implied-eval": "error",
  "no-new-func": "error",
  "no-script-url": "error",
  eqeqeq: "error",
  "no-var": "error",
  "prefer-const": "error",
  "no-restricted-properties": [
    "error",
    { object: "Math", property: "random", message: "Use crypto.getRandomValues. Math.random is predictable." },
    { object: "document", property: "write", message: "Never write HTML into the page." },
    { object: "document", property: "writeln", message: "Never write HTML into the page." },
  ],
  "no-restricted-syntax": [
    "error",
    {
      selector: "MemberExpression[property.name=/^(innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|srcdoc)$/]",
      message: "This parses text as HTML. Use textContent so a secret can never run as markup.",
    },
    {
      selector: "CallExpression[callee.property.name='setAttribute'][arguments.0.value=/^on/i]",
      message: "No inline event handlers.",
    },
  ],
};

export default [
  { ignores: ["node_modules/", ".netlify/", ".tmp/"] },
  js.configs.recommended,
  {
    files: ["public/js/**/*.js"],
    languageOptions: { ecmaVersion: 2024, sourceType: "module", globals: globals.browser },
    rules: banned,
  },
  {
    files: ["src/**/*.js", "netlify/**/*.mjs", "scripts/**/*.mjs", "test/**/*.js", "*.mjs", "*.js"],
    languageOptions: { ecmaVersion: 2024, sourceType: "module", globals: globals.node },
    rules: banned,
  },
  {
    // Negative-control fixtures break the rules on purpose. They are linted
    // by test/lint.test.js, which requires them to fail.
    ignores: ["test/fixtures/"],
  },
];
