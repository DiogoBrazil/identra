# ADR-0014: Rate limiting híbrido multi-dimensão (memória sharded + PostgreSQL 19)

- **Status:** Aceita
- **Data:** 2026-12-15
- **Complementa:** ADR-0001, ADR-0003, ADR-0007, ADR-0009, ADR-0010, ADR-0011, ADR-0013

## Contexto

O limitador anterior (`MultiDimRateLimiter`) operava exclusivamente em memória por instância, o que introduzia limitações estruturais em produção:

- **Multi-instância atrás de proxy reverso:** o orçamento efetivo de força bruta crescia proporcionalmente ao número de réplicas (achado F-06 de `docs/audits/auditoria-bughunter-2026-12-15.md`), permitindo contornar tetos de login e MFA alternando tentativas entre instâncias.
- **NAT/CGNAT e bloqueio de terceiros:** orçamentos globais baixos por identificador permitiam negação de serviço seletiva contra contas de terceiros a partir de qualquer IP (achado F-03), enquanto tetos rígidos por IP penalizavam escritórios e redes CGNAT legítimas. Endereços IPv6 também podiam rotacionar livremente dentro da mesma alocação `/64`.
- **Saturação de memória:** sem controle de admissão sensível a penalidades, um flood de chaves novas poderia expulsar buckets ativamente bloqueados (*cache eviction bypass*).

Pelo ADR-0001, o Identra mantém a implantação mínima (binário único + PostgreSQL 19), sem introduzir Redis nem depender de módulos externos no proxy reverso.

## Decisão

### 1. Arquitetura hexagonal e contrato (`outbound.RateLimiter` + `RateLimitLease`)

- A porta `outbound.RateLimiter` (`internal/application/port/outbound/rate_limiter.go`) define duas operações:
  - `Allow(ctx, policy, realmID, subjects...)`: avalia e consome 1 token de forma **atômica** em todas as dimensões fornecidas. Se qualquer dimensão negar, nenhum token é consumido e nenhum bucket fantasma é criado.
  - `Refund(ctx, policy, realmID, subjects...)`: devolve até 1 token por dimensão (limitado ao `Burst`).
- `AcquireRateLimit` retorna um `RateLimitLease` *one-shot* (`atomic.Bool`, idempotente sob chamadas repetidas, concorrentes ou `nil`), garantindo que o reembolso pós-verificação nunca restaure tokens extras.
- Um catálogo centralizado e validado na partida (`internal/adapters/outbound/ratelimit/policy.go`) declara 26 políticas de baixa cardinalidade divididas em `ScopeLocal` (16) e `ScopeGlobal` (10), roteadas pelo `HybridLimiter` (`hybrid.go`).

### 2. Armazenamento híbrido sem Redis

1. **`MemoryLimiter` (`ScopeLocal`, `memory.go`) — alta vazão por instância:**
   - Baseado em `golang.org/x/time/rate v0.16.0`, particionado em **64 shards** independentes. Avaliações multi-dimensão adquirem mutexes em ordem estritamente crescente de índice de shard (livre de deadlocks).
   - Teto padrão de `65536` buckets (`RATE_LIMIT_MEMORY_MAX_BUCKETS`, mínimo `64`).
   - **Admissão *penalty-aware* em três níveis:** (Tier 1) descarta buckets totalmente recuperados (`TokensAt >= Burst`) sem perda de estado; (Tier 2) remove até 10% dos buckets não bloqueados (`TokensAt >= 1.0`), priorizando maior razão restante e mais antigos; (Tier 3) **nunca expulsa buckets ativamente bloqueados (`TokensAt < 1.0`)**, recusando novas admissões quando o shard está 100% saturado de bloqueios.
   - Janitor incremental em background a cada `15s` (4 shards por passo).
   - Cobre as 16 políticas de alta vazão: OIDC (`oidc.authorize`, `oidc.token`, `oidc.introspect`, `oidc.revoke`, `oidc.userinfo`), API de gestão (`mgmt.read`, `mgmt.write`), API/console admin (`admin.api.read`, `admin.api.write`, `admin.unauth`, `admin.login.volume`), leituras públicas (`public.read`, incluindo `/docs` e `/docs/`), conclusões com token (`auth.recovery.complete`, `auth.verify.complete`), operações autenticadas de conta (`auth.account.ops`) e volume de login (`auth.login.volume`).
2. **`PostgresLimiter` (`ScopeGlobal`, `postgres.go`) — estado compartilhado para as 10 políticas críticas:**
   - Persiste na tabela convencional **`LOGGED`** `rate_limit_buckets (policy, key_hash, tat, expires_at)` (`migrations/00021_rate_limit_buckets.sql`), com `FILLFACTOR = 80` e índice em `expires_at`. A quantização de `expires_at` em janelas de 5 minutos mantém a coluna indexada inalterada em hits repetidos, favorecendo *HOT updates* no PostgreSQL.
   - Implementa **GCRA** (*Generic Cell Rate Algorithm*, matematicamente equivalente ao Token Bucket) multi-dimensão em uma única transação curta e independente: garante as linhas candidatas com `INSERT ... ON CONFLICT DO NOTHING`, trava-as em ordem estritamente crescente de `key_hash` (`ORDER BY key_hash FOR UPDATE`, livre de deadlocks), calcula todas as dimensões usando o `clock_timestamp()` autoritativo do banco, executa `ROLLBACK` se qualquer dimensão negar (zero *ghost rows*) e aplica `UPDATE` em lote no `COMMIT`.
   - Timeout dedicado `RATE_LIMIT_PG_TIMEOUT` (padrão `250ms`) e modo **fail-closed**: falhas ou timeout do PostgreSQL retornam `outbound.ErrRateLimitUnavailable`, mapeado para `HTTP 503 Service Unavailable`.
   - O janitor de manutenção (`usecase/maintenance`) remove linhas vencidas em lotes de 1000 após janela de retenção de **5 minutos** além de `expires_at`.
   - Cobre as **10 políticas críticas**:
     - `auth.login.fail` (`ip_id`, `id`) e `auth.login.fail_user` (`user`);
     - `auth.register` (`ip_prefix`, `email`);
     - `auth.recovery.request` (`ip_prefix`, `id`) e `auth.recovery.user` (`user`);
     - `auth.verify.resend` (`user`, `ip_prefix`);
     - `auth.mfa.verify` (`user`, `ip_prefix`);
     - `auth.account.reauth` (`user`, `session`, `ip_prefix`);
     - `admin.login.fail` (`ip_id`, `id`) e `admin.mfa.verify` (`admin`, `ip_prefix`).
   - `RATE_LIMIT_SHARED_STORE=memory` permanece disponível apenas para desenvolvimento local ou instância única.

### 3. Individualização, privacidade e separação volume vs. falhas

- **Chaves HMAC-SHA256 (`key.go`):** `KeyHasher` deriva uma chave dedicada de 32 bytes a partir da `MASTER_KEY` via **HKDF-SHA256** com contexto `"identra:ratelimit:key-hash:v1"`. O digest `HMAC(policy \0 realmID \0 dimension \0 valor)` isola criptograficamente os buckets por `realm_id` e política e impede armazenamento de PII (e-mail, CPF, telefone) ou IPs em claro no banco ou no WAL.
- **Normalização de IP (`internal/shared/ipkey`):** endereços IPv4 (incluindo IPv4-mapped IPv6) são normalizados em `/32` e IPv6 em `/64`, evitando evasão por rotação de endereços na mesma sub-rede.
- **Separação volume vs. falhas e `Refund` *one-shot*:**
  - `auth.login.volume` (`4/s`, burst `120`) e `admin.login.volume` (`1/s`, burst `30`) absorvem rajadas legítimas em escritórios/CGNAT sem bloquear outros usuários.
  - Falhas de login separam orçamento estrito por `(ip_prefix, id)` (`ip_id`: burst `5`, `+1/60s`) de um teto distribuído maior por identificador/usuário canônico (`id`/`user`: burst `20`, `+2/60s`; admin `id`: burst `15`, `+1/60s`), mitigando tanto força bruta distribuída e rotação de identificadores alternativos (e-mail/CPF/telefone) quanto negação de serviço seletiva contra terceiros (F-03).
  - O token de falha é reservado antes da verificação Argon2id e reembolsado via `RateLimitLease.Refund` quando a senha é válida — logins legítimos têm custo líquido zero no bucket de falhas, mantendo proteção contra rajadas concorrentes antes do término do hash.
- **Rotação da Master Key:** como os `key_hash` são irreversíveis e vinculados à `MASTER_KEY`, `identra rotate-master-key` executa `DELETE FROM rate_limit_buckets` atomicamente na mesma transação da rotação (ADR-0007).

### 4. Divisão de responsabilidades com o proxy reverso (`deploy/caddy/Caddyfile`)

- O Caddy oficial (`2.11.4`, sem módulos externos) atua apenas na borda de transporte: `max_header_size 16KiB`, `timeouts` (`read_header 5s`, `read_body 30s`, `write 30s`, `idle 60s`), `protocols h1 h2`, balanceamento `round_robin` sem reenvio após round trip e bloqueio externo de `/healthz`, `/readyz` e `/metrics` com `404` via `@internal_probes` (mantendo o `health_uri /healthz` interno diretamente contra os backends).
- Toda lógica contextual de rate limiting permanece no binário Go, preservando a independência de proxy (ADR-0011).
- Em `ENV=production`, o binário exige `TRUSTED_PROXIES` configurado (salvo `ALLOW_UNPROXIED_PRODUCTION=true` para implantações diretas), eliminando o colapso silencioso de limites por IP atrás de proxy (F-05).

### 5. Configuração, respostas HTTP e observabilidade

- **Configuração (`internal/infrastructure/config/ratelimit.go`):** `RATE_LIMIT_ENABLED` (padrão `true`, obrigatório `true` em `ENV=production`), `RATE_LIMIT_SHARED_STORE` (`postgres` padrão | `memory`), `RATE_LIMIT_MEMORY_MAX_BUCKETS` (padrão `65536`), `RATE_LIMIT_PG_TIMEOUT` (padrão `250ms`) e overrides por política/dimensão via `RATE_LIMIT_POLICY_<ENV_KEY>_RATE` e `_BURST`.
- **Respostas:** excesso de cota responde `HTTP 429 Too Many Requests` com `Retry-After` dinâmico em segundos inteiros (RFC 9110 §10.2.3), no formato nativo de cada superfície (erro OAuth 2.0 JSON no OIDC, RFC 9457 `application/problem+json` nas APIs admin/gestão, HTML nas páginas SSR e texto simples em rotas públicas brutas). Indisponibilidade do store global responde `HTTP 503 Service Unavailable` (fail-closed, sem `Retry-After` de cota).
- **Métricas Prometheus (`internal/infrastructure/telemetry/metrics.go`):** séries de baixa cardinalidade (sem PII/IP) com prefixo `identra_ratelimit_*`:
  - `identra_ratelimit_decisions_total{policy,outcome,dimension,store}`
  - `identra_ratelimit_duration_seconds_sum{policy,store}` e `identra_ratelimit_duration_seconds_count{policy,store}`
  - `identra_ratelimit_active_buckets{store}`
  - `identra_ratelimit_evictions_total{reason}` (`expired`, `soft_pressure`, `hard_cap`)
  - `identra_ratelimit_store_errors_total{store,action}` (`fail_closed`, `refund_error`)
  - `identra_http_requests_total` registra a classe dedicada `status="429"` separada de `4xx`.

### 6. Validação

- **Unitários e concorrência (`-race`):** `internal/adapters/outbound/ratelimit/ratelimit_test.go`, `internal/shared/ipkey/ipkey_test.go`, `internal/application/usecase/auth/ratelimit_regression_test.go` e testes HTTP das camadas auth, OIDC, admin e gestão.
- **Integração PostgreSQL 19:** `tests/integration/ratelimit_postgres_test.go` (GCRA multi-dimensão, concorrência sem deadlock, `Refund`, isolamento por realm e fail-closed) e `tests/integration/offline_rotation_test.go` (purga atômica de `rate_limit_buckets`).
- **Topologia 2 instâncias + Caddy:** `tests/topology/topology_test.go` (força bruta global distribuída em round-robin, isolamento entre realms e bloqueio externo `404` de `/healthz`, `/readyz` e `/metrics`).
- **Carga local Grafana k6:** `tests/load/ratelimit.js` (discovery sob carga, rampa em `/token` com `429` + `Retry-After`, força bruta global entre réplicas e tráfego NAT paralelo de usuários distintos sem falso bloqueio).

## Consequências

- **Positivas:**
  - limites de autenticação e abuso críticos exatos em implantações multi-instância sem introduzir Redis nem módulos externos no proxy;
  - nenhum identificador pessoal ou IP é gravado em claro no banco de dados ou WAL;
  - resistência comprovada a força bruta distribuída, bloqueio de terceiros, CGNAT, rotação IPv6 `/64` e *cache eviction bypass*;
  - separação clara entre `429` (cota) e `503` (indisponibilidade fail-closed), com métricas Prometheus dedicadas.
- **Negativas e trade-offs:**
  - **Tabela `LOGGED` em vez de `UNLOGGED`:** grava WAL nas 10 políticas críticas (volume baixo frente ao tráfego OIDC/API), em troca de preservar os limites de segurança após crashes, reinícios e failovers de HA do PostgreSQL; o custo de escrita é mitigado por `FILLFACTOR=80` e *HOT updates*;
  - **Sem Redis:** as 16 políticas `ScopeLocal` seguem por instância (orçamento efetivo proporcional às réplicas), evitando latência síncrona de banco no caminho quente de alta vazão e mantendo a simplicidade operacional do ADR-0001;
  - **Fail-closed no `ScopeGlobal`:** quedas ou lentidão do PostgreSQL acima de `RATE_LIMIT_PG_TIMEOUT` rejeitam autenticações críticas com `503` em vez de liberar sem proteção;
  - **Rotação da `MASTER_KEY`:** descarta os buckets ativos em `rate_limit_buckets` durante a janela de manutenção offline.
