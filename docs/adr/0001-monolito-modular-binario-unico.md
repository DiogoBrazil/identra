# ADR-0001: Monólito Modular em Binário Único com `go:embed`

- **Status:** Aceita
- **Data:** 2026-12-06

## Contexto
O Identra visa simplicidade operacional, baixo consumo de recursos e implantação self-hosted sem dependências distribuídas obrigatórias (Redis, Kafka, runtime Node.js em produção).

## Decisão
Adotar arquitetura de **monólito modular hexagonal pragmático** em Go (`github.com/DiogoBrazil/identra`), compilado em um único binário estático (`CGO_ENABLED=0`) contendo backend, migrations SQL, templates SSR de autenticação e assets da SPA administrativa incorporados via `go:embed`.

## Consequências
- **Positivas:** Implantação mínima (binário + PostgreSQL 19), latência zero entre módulos, refatoração segura em um único repositório.
- **Negativas:** Escalabilidade horizontal requer que todo estado compartilhado (sessões, códigos, tokens, outbox) permaneça exclusivamente no PostgreSQL.
