# Thin wrapper. The real entry point is `node demo.mjs`, which also works
# where make is not installed.

.PHONY: demo test lint audit secrets workflows

demo:
	node demo.mjs

test:
	npm test

lint:
	npm run lint

audit:
	node scripts/audit-deps.mjs

secrets:
	node scripts/scan-secrets.mjs

workflows:
	node scripts/lint-workflows.mjs
