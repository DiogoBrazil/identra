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
	test test-web test-e2e test-integration test-all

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

build: web-build ## Build single Go binary with embedded Admin SPA into bin/identra
	go build -trimpath -o bin/identra ./cmd/identra

fmt: ## Format Go files with gofmt
	gofmt -w .

vet: ## Run go vet across all packages
	go vet ./...

# --- Tests ---

test: ## Run Go unit, PoC, and E2E tests with race detector, with the count at the end
	$(GO_TEST) -count=1 -race ./...

test-web: web-check web-build ## Run Svelte 5 typecheck and production build verification

test-e2e: ## Run full-stack HTTP/security E2E tests, with the count at the end
	$(GO_TEST) -count=1 -race ./tests/e2e/...

test-integration: db-up ## Run PostgreSQL 19 RLS integration tests against Docker Postgres, with the count at the end
	IDENTRA_TEST_MIGRATOR_DATABASE_URL="$(TEST_MIGRATOR_DSN)" \
	IDENTRA_TEST_DATABASE_URL="$(TEST_APP_DSN)" \
	$(GO_TEST) -count=1 -race ./tests/integration/...

test-all: test-web vet test test-integration ## Run frontend checks, go vet, race tests, and PG19 integration tests
