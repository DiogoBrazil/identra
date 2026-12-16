# ADR-0001: Monólito Modular em Binário Único com `go:embed`

- **Status:** Aceita
- **Data:** 2026-12-06

## Contexto
O Identra visa simplicidade operacional, baixo consumo de recursos e implantação self-hosted sem dependências distribuídas obrigatórias (Redis, Kafka, runtime Node.js em produção).

## Decisão
Adotar arquitetura de **monólito modular hexagonal pragmático** em Go (`github.com/DiogoBrazil/identra`), compilado em um único binário estático (`CGO_ENABLED=0`) contendo backend, migrations SQL, templates SSR de autenticação, assets da SPA administrativa e o portal de documentação em `/docs` ([ADR-0013](0013-portal-de-documentacao.md)) incorporados via `go:embed`.

## Consequências
- **Positivas:** Implantação mínima (binário + PostgreSQL 19), latência zero entre módulos, refatoração segura em um único repositório.
- **Negativas:** Escalabilidade horizontal requer que todo estado compartilhado (sessões, códigos, tokens, outbox, nonces antirreplay/DPoP, idempotência e buckets críticos de rate limiting em `rate_limit_buckets`, conforme [ADR-0014](0014-rate-limiting-hibrido.md)) permaneça exclusivamente no PostgreSQL.
