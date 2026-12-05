SHELL := /bin/sh

.PHONY: init bake bake-slm up down test verify-isolation

init:
	./scripts/init-secrets.sh

bake:
	./scripts/compose.sh -f compose.baker.yaml run --rm baker

bake-slm:
	./scripts/compose.sh -f compose.baker.yaml --profile slm run --rm baker-slm

up:
	./scripts/compose.sh -f compose.yaml up -d --build

down:
	./scripts/compose.sh -f compose.yaml down -v

test:
	go test ./ioc-engine/...
	python3 -m pytest -q tests

verify-isolation:
	./scripts/harden-dmz-firewall.sh --check-only
