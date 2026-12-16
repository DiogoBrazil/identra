# ADR-0004: PostgreSQL 19, `pgx/v5`, `sqlc`, `goose/v3` e UUIDv7 Nativo

- **Status:** Aceita
- **Data:** 2026-12-06

## Contexto
Precisamos de acesso SQL explícito e previsível para controlar transações RLS, `SELECT FOR UPDATE`, JSONB e constraints compostas, com chaves primárias UUID eficientes em B-tree.

## Decisão
- Banco: **PostgreSQL 19** (porta externa `5435` em desenvolvimento via `compose.yml`), utilizando `uuidv7()` nativo (RFC 9562) como padrão para PKs.
- Driver e queries: `github.com/jackc/pgx/v5` (`pgxpool`) com SQL explícito escrito à mão nos repositórios (o plano inicial incluía `sqlc`, descartado por simplicidade diante do uso intensivo de transações RLS dinâmicas e queries compostas).
- Migrations: `github.com/pressly/goose/v3` embarcadas via `go:embed` e protegidas por `pg_advisory_lock`.

## Consequências
- **Positivas:** Zero magia de ORM, SQL auditável, excelente localidade de índices com UUIDv7 sem extensões de terceiros.
- **Negativas:** Queries SQL são mantidas explicitamente pelos desenvolvedores.
