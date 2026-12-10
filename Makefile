.PHONY: demo-files demo-monitor setup gen-types test lint build-ui push-engine deploy install logs

TAG ?= v0.1.0
SITE ?=

demo-files:
	cd engine && uv run python -m tests.fixtures.make_fixtures --demo ../demo-files

demo-monitor:
	node demo-monitor/server.mjs

setup:
	npm ci && npm --prefix static/app ci && (cd engine && uv sync --python 3.12)

gen-types:
	npx tsx scripts/gen-types.ts

test:
	npm test && (cd engine && uv run pytest -q) && npx tsc --noEmit && npm --prefix static/app run typecheck

lint:
	(cd engine && uv run ruff check app tests && uv run ruff format --check app tests) && npx tsc --noEmit && npm --prefix static/app run typecheck

build-ui:
	npm --prefix static/app run build

push-engine:
	./scripts/push-engine.sh $(TAG)

deploy: build-ui
	NODE_OPTIONS="--dns-result-order=ipv4first --no-network-family-autoselection" forge deploy -e development

install:
	forge install --site $(SITE) --product jira -e development

logs:
	forge logs -e development ; forge logs --containers -e development
