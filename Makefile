.DEFAULT_GOAL := help

POSTGRES_PORT ?= 5435
export POSTGRES_PORT

# Host port published by compose.yml; read from .env (not exported, so compose keeps reading .env itself).
IDENTRA_PORT ?= $(or $(shell sed -n 's/^IDENTRA_PORT=\([0-9]*\).*/\1/p' .env 2>/dev/null),28080)

ADMIN_EMAIL ?= admin@example.com
ADMIN_PASSWORD ?= identra-dev-admin-password-15+

TEST_MIGRATOR_DSN ?= postgres://identra_migrator:identra_migrator_dev_password@127.0.0.1:$(POSTGRES_PORT)/identra?sslmode=disable
# Runs go test and ends with a colored count of tests and subtests.
GO_TEST := bash ./scripts/go-test.sh

TEST_APP_DSN ?= postgres://identra_app:identra_app_dev_password@127.0.0.1:$(POSTGRES_PORT)/identra?sslmode=disable

.PHONY: help up down down-v restart ps logs logs-app docker-build \
	db-up migrate bootstrap-admin psql health \
	web-install web-check web-build web-dev build fmt vet \
	docs-install docs-check docs-build docs-dev examples-test examples-live \
	test test-web test-e2e test-integration test-all \
	topology-up topology-app topology-test topology-browser topology-down

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# --- Docker Compose Stack ---

up: ## Build and start full stack (PostgreSQL 19 + migrations + Identra)
	docker compose up -d --build
	@echo ""
	@echo "Identra is starting:"
	@echo "  Admin UI: http://localhost:$(IDENTRA_PORT)/admin/"
	@echo "  Health:   http://localhost:$(IDENTRA_PORT)/healthz"
	@echo "  Metrics:  http://127.0.0.1:9090/metrics"
	@echo "  E-mails:  http://127.0.0.1:8027 (Mailpit)"
	@echo ""
	@echo "The first admin is created at startup from ADMIN_EMAIL / ADMIN_PASSWORD in .env."

down: ## Stop and remove containers (preserve database volume)
	docker compose down

down-v: ## Stop containers and DELETE database volume (full reset)
	docker compose down -v

restart: ## Restart the identra application container
	docker compose restart identra

ps: ## Show Docker Compose service status
	docker compose ps

logs: ## Follow logs from all Docker Compose services
	docker compose logs -f

logs-app: ## Follow logs from the identra container only
	docker compose logs -f identra

docker-build: ## Rebuild Docker images without starting containers
	docker compose build

db-up: ## Start only PostgreSQL 19 (host port POSTGRES_PORT, default 5435)
	docker compose up -d postgres

migrate: ## Run Goose database migrations via Docker
	docker compose run --rm migrate

bootstrap-admin: ## Manually create initial global admin (alternative to the startup seed)
	docker compose run --rm --no-deps \
		-e IDENTRA_BOOTSTRAP_PASSWORD="$(ADMIN_PASSWORD)" \
		identra bootstrap-admin --email "$(ADMIN_EMAIL)"

psql: ## Open interactive psql shell in the PostgreSQL container
	docker compose exec postgres psql -U postgres -d identra

health: ## Check HTTP healthz and readyz endpoints
	curl -fsS http://127.0.0.1:$(IDENTRA_PORT)/healthz && echo ""
	curl -fsS http://127.0.0.1:$(IDENTRA_PORT)/readyz && echo ""

# --- Frontend & Go Build ---

web-install: ## Install Admin SPA npm dependencies
	cd web/admin && npm ci

web-check: ## Typecheck Svelte 5 Admin SPA
	cd web/admin && npm run check

web-build: ## Build Admin SPA assets for Go go:embed
	cd web/admin && npm run build

web-dev: ## Run Vite dev server with hot reload (proxies /api to :8080)
	cd web/admin && npm run dev

docs-install: ## Install developer portal (Astro Starlight) npm dependencies
	cd web/docs && npm ci

docs-check: ## Typecheck the developer portal
	cd web/docs && npm run check

docs-build: ## Build the developer portal (/docs) for Go go:embed
	cd web/docs && npm run build

docs-dev: ## Run the developer portal dev server (http://localhost:4321/docs/)
	cd web/docs && npm run dev

examples-test: ## Offline tests of the executable examples (examples/*)
	cd examples/go-resource-server && go vet ./... && go test ./...
	cd examples/go-service-account && go vet ./... && go test ./...
	cd examples/spa-typescript && npm ci && npm run check && npm test

examples-live: ## Examples against a local Identra (needs each example's .env, E2E_EMAIL and E2E_PASSWORD)
	cd examples/go-service-account && IDENTRA_LIVE=1 go test -count=1 -run TestLive -v .
	cd examples/spa-typescript && npm run e2e

build: web-build docs-build ## Build single Go binary with embedded Admin SPA and developer portal into bin/identra
	go build -trimpath -o bin/identra ./cmd/identra

fmt: ## Format Go files with gofmt
	gofmt -w .

vet: ## Run go vet across all packages
	go vet ./...

# --- Tests ---

test: ## Run Go unit, PoC, and E2E tests with race detector, with the count at the end
	$(GO_TEST) -count=1 -race ./...

test-web: web-check web-build docs-build ## Run Svelte 5 typecheck and admin/portal production builds

test-e2e: ## Run full-stack HTTP/security E2E tests, with the count at the end
	$(GO_TEST) -count=1 -race ./tests/e2e/...

test-integration: db-up ## Run PostgreSQL 19 RLS integration tests against Docker Postgres, with the count at the end
	IDENTRA_TEST_MIGRATOR_DATABASE_URL="$(TEST_MIGRATOR_DSN)" \
	IDENTRA_TEST_DATABASE_URL="$(TEST_APP_DSN)" \
	$(GO_TEST) -count=1 -race ./tests/integration/...

test-all: test-web vet test test-integration ## Run frontend checks, go vet, race tests, and PG19 integration tests

# --- Production-like topology: Caddy + 2 Identra instances over verified TLS (deploy/caddy) ---

TOPOLOGY := docker compose -f deploy/caddy/compose.yml
TOPOLOGY_OUT := deploy/caddy/out

topology-up: ## Start Caddy (local CA) + 2 Identra instances (HTTPS backends) + PostgreSQL 19; export the Caddy root CA
	@test -f deploy/caddy/certs/backend-ca.pem || ./deploy/caddy/gen-backend-certs.sh
	@test -f deploy/caddy/.env || { umask 077; printf 'TOPOLOGY_MASTER_KEY=%s\nTOPOLOGY_ADMIN_PASSWORD=%s\nTOPOLOGY_PG_PASSWORD=%s\n' \
		"$$(openssl rand -base64 32)" "$$(openssl rand -hex 16)" "$$(openssl rand -hex 16)" > deploy/caddy/.env; }
	@mkdir -p $(TOPOLOGY_OUT)/portal $(TOPOLOGY_OUT)/keys
	$(TOPOLOGY) up -d --build --wait postgres migrate identra-1 identra-2 caddy
	@until $(TOPOLOGY) exec -T caddy test -s /data/caddy/pki/authorities/local/root.crt; do sleep 1; done
	$(TOPOLOGY) cp caddy:/data/caddy/pki/authorities/local/root.crt $(TOPOLOGY_OUT)/caddy-root.crt
	chmod 0644 $(TOPOLOGY_OUT)/caddy-root.crt
	@echo "Caddy root CA: $(TOPOLOGY_OUT)/caddy-root.crt (trust it in clients; never disable verification)"

topology-app: ## Start api-to-test in the topology (binary in deploy/caddy/out/api and the topology-test provisioning output)
	$(TOPOLOGY) --profile app up -d api-to-test

topology-test: ## Run the topology tests through Caddy with the exported root CA trusted
	IDENTRA_TOPOLOGY=1 SSL_CERT_FILE=$(TOPOLOGY_OUT)/caddy-root.crt \
	TOPOLOGY_ADMIN_PASSWORD="$$(sed -n 's/^TOPOLOGY_ADMIN_PASSWORD=//p' deploy/caddy/.env)" \
	TOPOLOGY_OUT="$(abspath $(TOPOLOGY_OUT))" \
	$(GO_TEST) -count=1 ./tests/topology/...

topology-browser: ## Browser flow (Chromium trusting only the Caddy root via NSS); needs PLAYWRIGHT_CORE and CHROMIUM
	@test -n "$(PLAYWRIGHT_CORE)" -a -n "$(CHROMIUM)" || { echo "Set PLAYWRIGHT_CORE=<path to playwright-core> CHROMIUM=<chromium binary>"; exit 1; }
	@rm -rf $(TOPOLOGY_OUT)/browser && mkdir -p $(TOPOLOGY_OUT)/browser/home/.pki/nssdb $(TOPOLOGY_OUT)/browser/empty
	docker run --rm -v "$(abspath $(TOPOLOGY_OUT))/browser/home/.pki/nssdb:/nssdb" -v "$(abspath $(TOPOLOGY_OUT))/caddy-root.crt:/ca.crt:ro" alpine:3.22 \
		sh -c 'apk add -q nss-tools >/dev/null && certutil -N -d sql:/nssdb --empty-password && certutil -A -d sql:/nssdb -n caddy-local-root -t "C,," -i /ca.crt && chown -R $(shell id -u):$(shell id -g) /nssdb'
	set -a; . $(TOPOLOGY_OUT)/login.env; set +a; \
	BROWSER_HOME="$(abspath $(TOPOLOGY_OUT))/browser/home" BROWSER_EMPTY_HOME="$(abspath $(TOPOLOGY_OUT))/browser/empty" \
	PLAYWRIGHT_CORE="$(PLAYWRIGHT_CORE)" CHROMIUM="$(CHROMIUM)" WAIT_REFRESH="$(WAIT_REFRESH)" node tests/topology/browser-flow.cjs

topology-down: ## Remove the topology containers and volumes (test data only)
	$(TOPOLOGY) --profile app down -v
