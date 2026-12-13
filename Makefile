SHELL := /bin/sh
COMPOSE := ./scripts/compose.sh
DOCKER := ./scripts/docker.sh
GO ?= go
E2E_COMPOSE := $(COMPOSE) -f compose.yaml -f compose.e2e.yaml --profile e2e

.PHONY: help setup info init render rotate-secrets status unban bake openui-prompt openui-render openui-check up up-e2e recreate down down-v notify-up notify-down notify-logs notify-check waf-sync-up waf-sync-down waf-sync-logs waf-sync-check logs pull build test test-go test-python test-lua test-lua-unit test-vector test-edge e2e e2e-base-path verify-isolation firewall-apply firewall-check benchmark loadtest validate fmt clean

help:
	@echo "make setup            one-command fresh install (init + bake + up + URL)"
	@echo "make info             print decoy URL and next integration steps"
	@echo "make init             initialize missing secrets, TLS cert, rendered configs (preserves strong secrets)"
	@echo "make render           re-render ACL + edge-config.json from .env/YAML without rotating secrets"
	@echo "make rotate-secrets   explicitly rotate Valkey, API and webhook HMAC secrets (then run make recreate)"
	@echo "make status           show live IoC counts, tier/class breakdown and top active actors"
	@echo "make unban IP=<ip>    remove a false-positive IP from SQLite and Valkey session state"
	@echo "make pull             pre-pull all pinned public images (no login needed)"
	@echo "make build            build edge + ioc-engine sequentially (low memory)"
	@echo "make bake             build and run the deterministic air-gapped baker"
	@echo "make openui-prompt    print the AI OpenUI world-design prompt (pass SCENARIO=...)"
	@echo "make openui-render    render baker/openui/programs/*.openui into templates"
	@echo "make openui-check     verify OpenUI templates and prompt are up to date"
	@echo "make up               build and start the hardened live stack"
	@echo "make recreate         apply config/secret changes, keep data volumes"
	@echo "make up-e2e           start the stack with E2E overrides (dry-run off)"
	@echo "make e2e              run the full T0-T4 + feed + webhook test suite"
	@echo "make e2e-base-path    full-capability production path-prefix E2E (/staging)"
	@echo "make test             Go, Python, Lua, Vector and nginx checks"
	@echo "make verify-isolation runtime isolation checks"
	@echo "make benchmark        RAM/CPU/latency overhead measurement"
	@echo "make loadtest         sustained concurrent load against the edge"
	@echo "make firewall-apply   apply the host DOCKER-USER egress lock (root)"
	@echo "make firewall-check   verify the host egress lock (root)"
	@echo "make down             stop the stack (KEEPS data volumes)"
	@echo "make down-v           stop the stack and DELETE data volumes"
	@echo "make notify-up        build/start the optional notification relay"
	@echo "make notify-down      stop the notification relay only"
	@echo "make notify-logs      follow notification relay logs"
	@echo "make notify-check     validate configs/notify.toml in the relay image"
	@echo "make waf-sync-up      build/start the optional WAF sync container (API targets)"
	@echo "make waf-sync-down    stop the WAF sync container only"
	@echo "make waf-sync-logs    follow WAF sync logs"
	@echo "make waf-sync-check   validate configs/waf-sync.toml in the WAF sync image"

init:
	./scripts/init-secrets.sh

render:
	./scripts/init-secrets.sh

rotate-secrets:
	./scripts/init-secrets.sh --rotate

status:
	python3 scripts/mgctl.py status

unban:
	@test -n "$(IP)" || (echo "usage: make unban IP=203.0.113.7" >&2; exit 2)
	python3 scripts/mgctl.py unban "$(IP)"

# Pull the pinned public images up front. No registry login is required; the
# wrapper falls back to a neutral credential config when the desktop helper
# is unusable (headless server/CI).
pull:
	./scripts/pull-images.sh

# Build one service at a time. `up --build` builds edge and ioc-engine
# concurrently, which can push a 1 GB host into the OOM killer during the Go
# compile; the ioc build stage also caps GOMEMLIMIT.
build: check-init
	$(COMPOSE) -f compose.yaml build edge
	$(COMPOSE) -f compose.yaml build ioc-engine

# Destructive convenience path: resets containers/volumes, then creates a
# fully working stack with the current .env (or inline env overrides).
setup:
	@echo "==> Fresh MirageGate setup (containers and volumes are reset)"
	$(COMPOSE) -f compose.yaml down -v --remove-orphans >/dev/null 2>&1 || true
	./scripts/init-secrets.sh
	./scripts/bake.sh deterministic
	$(MAKE) build
	$(COMPOSE) -f compose.yaml up -d --no-build
	@./scripts/integration-info.sh

info:
	./scripts/integration-info.sh

check-init:
	@test -f .env || (echo "missing .env: run 'make init' first" >&2; exit 1)
	@test -f certs/tls.crt || (echo "missing certs: run 'make init' first" >&2; exit 1)

check-worlds:
	@test -f worlds/seed_01/ledger.json || (echo "missing worlds: run 'make bake' first" >&2; exit 1)

bake: check-init
	./scripts/bake.sh deterministic

openui-prompt:
	@if [ -n "$(SCENARIO)" ]; then \
		cd baker/openui && node prompt.mjs --scenario "$(SCENARIO)"; \
	else \
		cat baker/openui/WORLD_DESIGN_PROMPT.md; \
	fi

openui-render:
	cd baker/openui && npm run render

openui-check:
	cd baker/openui && npm run check

up: check-init check-worlds
	$(MAKE) build
	$(COMPOSE) -f compose.yaml up -d --no-build

# Recreate live containers with current config/secrets while keeping named
# data volumes. Use this after "make init" or policy/cert changes.
recreate: check-init
	$(MAKE) build
	$(COMPOSE) -f compose.yaml up -d --force-recreate --no-build

up-e2e: check-init check-worlds
	MIRAGE_DRY_RUN=false $(E2E_COMPOSE) up -d --build

down:
	$(E2E_COMPOSE) down --remove-orphans || $(COMPOSE) -f compose.yaml down --remove-orphans

# Destructive: deletes IOC evidence and all state volumes.
down-v:
	$(E2E_COMPOSE) down -v --remove-orphans || $(COMPOSE) -f compose.yaml down -v --remove-orphans

logs:
	$(COMPOSE) -f compose.yaml logs -f --tail=200

# Optional notification relay: an overlay, so the core stack and `make up` are
# untouched. configs/notify.toml is operator-owned and gitignored.
notify-check:
	@test -f configs/notify.toml || (echo "missing configs/notify.toml: copy configs/notify.example.toml" >&2; exit 1)
	$(COMPOSE) -f compose.yaml -f compose.notify.yaml build notify-relay
	$(COMPOSE) -f compose.yaml -f compose.notify.yaml run --rm --no-deps notify-relay --check

notify-up: notify-check
	$(COMPOSE) -f compose.yaml -f compose.notify.yaml up -d --no-build notify-relay

notify-down:
	$(COMPOSE) -f compose.yaml -f compose.notify.yaml rm -sf notify-relay

notify-logs:
	$(COMPOSE) -f compose.yaml -f compose.notify.yaml logs -f --tail=200 notify-relay

# Optional downstream WAF sync overlay (API targets: Cloudflare/CrowdSec/webhook).
# Kept separate from notify-relay so chat alerting never holds Pull API or WAF tokens.
waf-sync-check:
	@test -f configs/waf-sync.toml || (echo "missing configs/waf-sync.toml: copy configs/waf-sync.example.toml" >&2; exit 1)
	$(COMPOSE) -f compose.yaml -f compose.waf-sync.yaml build waf-sync
	$(COMPOSE) -f compose.yaml -f compose.waf-sync.yaml run --rm --no-deps waf-sync --config /etc/miragegate/waf-sync.toml --check

waf-sync-up: waf-sync-check
	$(COMPOSE) -f compose.yaml -f compose.waf-sync.yaml up -d --no-build waf-sync

waf-sync-down:
	$(COMPOSE) -f compose.yaml -f compose.waf-sync.yaml rm -sf waf-sync

waf-sync-logs:
	$(COMPOSE) -f compose.yaml -f compose.waf-sync.yaml logs -f --tail=200 waf-sync

test: test-go test-python test-lua test-lua-unit test-vector test-edge

test-go:
	cd ioc-engine && $(GO) vet ./... && $(GO) test -race ./...

test-python:
	python3 -m unittest discover -s tests -p 'test_*.py' -v

test-lua:
	./scripts/lint-lua.sh

test-lua-unit:
	./scripts/test-lua.sh

test-vector:
	$(DOCKER) run --rm -v "$(CURDIR)/configs/vector.yaml:/etc/vector/vector.yaml:ro" \
		timberio/vector:0.63.0-distroless-libc@sha256:5f46b23416108245581f8b87550ca1c1b23be78fb7dac9c4f51207ad03afc904 validate /etc/vector/vector.yaml

test-edge: check-init
	$(DOCKER) build -t miragegate-edge:test ./edge
	$(DOCKER) run --rm --user 0:0 \
		--tmpfs /tmp \
		-v "$(CURDIR)/certs:/etc/miragegate/tls:ro" \
		-v "$(CURDIR)/worlds:/var/www/worlds:ro" \
		-v "$(CURDIR)/configs/edge-config.json:/etc/miragegate/edge.json:ro" \
		--entrypoint /usr/local/openresty/bin/openresty \
		miragegate-edge:test -t

e2e:
	$(E2E_COMPOSE) down -v --remove-orphans || true
	$(MAKE) up-e2e
	python3 tests/e2e_agent_sim.py
	$(MAKE) verify-isolation

# Full-capability production path-prefix mode (base_path: /staging).
# Leaves the stack running (like `make e2e`) so benchmark/loadtest can follow.
e2e-base-path: check-init check-worlds
	python3 scripts/render_edge_config.py configs/miragegate.basepath.yaml configs/edge-config.basepath.json
	$(COMPOSE) -f compose.yaml -f compose.basepath.yaml down -v --remove-orphans || true
	HOST_GUARD=enforce ALLOWED_HOSTS=127.0.0.1,localhost $(COMPOSE) -f compose.yaml -f compose.basepath.yaml up -d --build
	python3 tests/e2e_base_path.py

verify-isolation:
	./scripts/verify-isolation.sh

firewall-apply:
	sudo ./scripts/harden-dmz-firewall.sh apply

firewall-check:
	sudo ./scripts/harden-dmz-firewall.sh check

benchmark:
	python3 tests/benchmark_cost.py

loadtest:
	python3 tests/load_test.py

validate:
	$(E2E_COMPOSE) config -q
	$(COMPOSE) -f compose.baker.yaml config -q
	$(COMPOSE) -f compose.yaml -f compose.notify.yaml config -q
	$(COMPOSE) -f compose.yaml -f compose.waf-sync.yaml config -q
	$(MAKE) test

fmt:
	cd ioc-engine && $(GO) fmt ./...
	python3 -m compileall -q baker tests
	sh -n scripts/*.sh

clean:
	$(E2E_COMPOSE) down -v --remove-orphans || true
	@if [ -d worlds ]; then \
		$(DOCKER) run --rm -v "$(CURDIR)/worlds:/w" busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 sh -c 'rm -rf /w/*' || true; \
		rmdir worlds 2>/dev/null || true; \
	fi
	rm -rf certs
	rm -f configs/valkey.acl configs/edge-config.json configs/miragegate.yaml \
	      configs/edge-config.basepath.json configs/world.json
