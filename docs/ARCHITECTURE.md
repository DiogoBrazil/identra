# Arquitetura do Backend do Identra (Hexagonal / Ports and Adapters)

Este documento descreve a arquitetura hexagonal do backend Go do Identra, a direção permitida das dependências, o funcionamento da composição no `bootstrap`, as diretrizes para novas funcionalidades e o guia de substituição de adapters externos (incluindo o PostgreSQL).

---

## 1. Visão Geral das Camadas

```text
cmd/identra/                # Entrypoint fino da CLI (delega tudo para internal/bootstrap)
internal/
├── arch_test.go            # Verificação automatizada de fronteiras entre camadas (go/parser)
├── domain/entities/        # Regras de negócio, entidades, VOs, invariantes e erros de domínio
├── application/
│   ├── port/inbound/       # Contratos dos casos de uso consumidos por HTTP, OIDC, CLI e workers
│   ├── port/outbound/      # Contratos de saída (repositórios, TxManager, cripto, SMTP, rate limit, logout)
│   └── usecase/            # Casos de uso / serviços de aplicação (orquestração e regras de aplicação)
│       └── internal/txaudit/ # Helpers de transação + auditoria compartilhados pelos casos de uso
├── adapters/
│   ├── inbound/            # Pontos de entrada (HTTP raiz, Admin REST API, API de gerenciamento, Auth SSR UI, OIDC Provider)
│   └── outbound/           # Implementações concretas (PostgreSQL, Argon2id/AES-GCM/ES256/TOTP, SMTP, HTTP anti-SSRF, rate limiter)
├── infrastructure/         # Configuração, pool/migrations PostgreSQL, factory *http.Server, logger/métricas
├── bootstrap/              # Composition Root: único local que instancia e conecta implementações concretas
├── shared/                 # Utilitários transversais: correlation (IDs, ClientIP, redaction), ipkey (IPv4 /32 e IPv6 /64), reqmemo (memo por requisição) e secjson (JSON estrito e validação JWK P-256)
└── testsupport/            # Fakes em memória das portas outbound para testes isolados
```

### Responsabilidades de Cada Camada

- **`internal/domain/entities/*`**: Contém exclusivamente entidades, value objects, regras de validação, normalização, mapeamento puro de claims OIDC e erros sentinela de domínio (`admin`, `audit`, `auth`, `client`, `identity`, `key`, `notify`, `oidc`, `realm`). As regras dos atributos de identidade e do login único ficam em `identity.CheckIdentityRules` ([ADR-0016](adr/0016-atributos-de-identidade-e-login-unico.md)), e a exigência de e-mail verificado em `auth.EmailVerificationRequired`, com `activeSessionSQL` como equivalente em SQL: as duas mudam juntas. Não depende de banco de dados, HTTP, bibliotecas OIDC ou infraestrutura.
- **`internal/application/port/{inbound,outbound}`**: Define os contratos que isolam o núcleo da aplicação. Os ports `outbound` expressam as necessidades reais dos casos de uso sem vazar `pgx`, SQL, `net/http`, `zitadel/oidc` ou detalhes de bibliotecas criptográficas.
- **`internal/application/usecase/*`**: Orquestra fluxos de negócio, validações cross-domain (ex.: `SchemaReferenceGuard` e a checagem das fontes de claims contra o schema publicado nos services de realm e client), transações atômicas via `outbound.TxManager` e gravação de auditoria via `inbound.AuditUseCase`, ambas por meio de `usecase/internal/txaudit`. As regras de negócio ficam aqui, não nos handlers: tamanho mínimo de senha, limites de grace period, nova verificação ao trocar o e-mail (`UpdateUser`) e prova do fator atual para trocar ou desativar o TOTP.
- **`internal/adapters/inbound/*`**:
  - `http/`: Router raiz, isolamento por host (`PUBLIC_BASE_URL` vs `ADMIN_BASE_URL`), `/healthz`, `/readyz`, middlewares de segurança (CSP, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, HSTS, limite de payload, prazo por requisição, request ID, `client_ip` no contexto/access log) e `publicRateLimitMiddleware` (`/docs`).
  - `http/clientip/`: Extração confiável do IP do cliente via `X-Forwarded-For` da direita para a esquerda, pulando `TRUSTED_PROXIES`.
  - `http/httpapi/`: Helpers JSON compartilhados pelas APIs admin e de gerenciamento: `Cache-Control: no-store` em respostas JSON e problem details (RFC 9457), decodificação estrita do corpo (campos desconhecidos e conteúdo após o objeto são recusados), `If-Match`/`ETag`, helpers de rate limit (`SetRetryAfter`, `WriteRateLimited`, `WriteRateLimitUnavailable`) e mapeamento de erros de domínio para HTTP.
  - `http/admin/`: REST API administrativa (`/api/v1/admin/*`), consumindo exclusivamente interfaces `inbound.*UseCase`.
  - `http/auth/`: Páginas SSR de autenticação, cadastro (incluindo upload opcional de foto de perfil), MFA, recuperação de senha, verificação e reenvio público de e-mail (`/resend-verification`), alteração verificada de e-mail com confirmação ou veto pelo endereço anterior (`/verify-email-change`, `/approve-email-change`, `/cancel-email-change`), consentimento OIDC, portal da conta (`/account`, incluindo gestão de foto de perfil em `/account/avatar`, step-up reauth, gestão de e-mail pendente e autoexclusão opcional), confirmação de logout (`/logout/confirm`) e mídia estática pública (`/static/logo` e `/static/avatars/{token}`, servidos com `Cross-Origin-Resource-Policy: cross-origin` e `CSP: default-src 'none'; sandbox`). ([ADR-0015](adr/0015-autogerenciamento-conta-e-alteracao-email.md))
  - `http/management/`: API de gerenciamento por realm (`/realms/{slug}/api/v1/*`) para contas de serviço (`client_credentials`), com checagem ao vivo de permissões ([ADR-0009](adr/0009-contas-de-servico-e-api-de-gerenciamento.md)). Inclui as operações de conta: busca por e-mail, `send-invite`, `sessions/revoke` ([ADR-0017](adr/0017-operacoes-de-conta-na-api-de-gerenciamento.md)), download autenticado somente leitura de foto (`GET /api/v1/users/{user_id}/avatar`), `logo.url` em `/realm` e `avatar.url` condicional a `public_url` em `/users`.
  - `http/sessioncookie/`: Nomes e limpeza de cookies SSO e de fluxo (`identra_sso_session`, `identra_auth_csrf`, `identra_mfa_challenge`, `identra_login_binding`, cookies admin) compartilhados apenas entre adapters HTTP inbound.
  - `httpsec/`: Verificação criptográfica na borda HTTP: `private_key_jwt` (`client_assertion`), provas DPoP (RFC 9449), HTTP Message Signatures (RFC 9421) e canonicalização do alvo público.
  - `oidc/`: Provedor OAuth 2.0 / OpenID Connect multi-realm (`zitadel/oidc/v3`), usando `outbound.TxManager` e `TransactionalGrantStore` para trocas atômicas em `/token`. Também emite os tokens `client_credentials` das contas de serviço, fornece o verificador desses tokens (`ServiceAccountVerifier`) e encaminha `/realms/{slug}/api/v1/*` ao handler de gerenciamento com o realm já resolvido.
- **`internal/adapters/outbound/*`**:
  - `postgres/`: `TxManager` (propaga transações com `set_config` RLS via `context.Context`) e todos os repositórios PostgreSQL 19.
  - `imaging/`: `LogoSanitizer` e `AvatarSanitizer`. Identificam PNG, JPEG ou WebP pelos magic bytes, conferem dimensões antes de decodificar e regravam como PNG limpo (no `AvatarSanitizer`, com correção de orientação EXIF, recorte quadrado centralizado 1:1 e redimensionamento para até 256×256 px) ([ADR-0012](adr/0012-personalizacao-e-logotipo-do-realm.md)).
  - `crypto/`: `EnvelopeCipher` (HKDF-SHA256 + AES-256-GCM), `PasswordHasher` (Argon2id), `ES256KeyGenerator`, `OTPProvider` (`pquerna/otp`) e `HKDFIndexHasher`.
  - `mail/`: `SMTPSender` com proteção anti-SSRF e TLS obrigatório/configurável.
  - `httpclient/`: `BackChannelLogoutDispatcher` com dialer anti-SSRF e assinatura JWT ES256 (`go-jose/v4`).
  - `ratelimit/`: Rate limiting híbrido Token Bucket / GCRA composto por `HybridLimiter` (roteamento por escopo local/global + logs e telemetria), `MemoryLimiter` (64 shards em memória usando `golang.org/x/time/rate` com admissão penalty-aware que nunca evicta buckets penalizados), `PostgresLimiter` (tabela `LOGGED` `rate_limit_buckets` da migration `00021`, GCRA atômico fail-closed), `KeyHasher` (derivação HKDF/HMAC-SHA256 da `MASTER_KEY` + prefixação IPv6 `/64` via `shared/ipkey`) e `Catalog` centralizado de políticas.
- **`web/`** (fora de `internal/`, embutido com `go:embed`):
  - `web/admin`: console administrativo (Svelte);
  - `web/auth`: templates das páginas de autenticação;
  - `web/docs`: portal público de documentação (Astro Starlight), servido em `/docs/` nos dois hosts com CSP própria ([ADR-0013](adr/0013-portal-de-documentacao.md)). O pacote `docsweb` só serve arquivos estáticos e não depende de nenhuma camada de `internal/`.
- **`examples/`**: exemplos de integração executáveis, cada um com módulo próprio. Não entram no binário nem na imagem final.
- **`internal/infrastructure/*`**: Componentes técnicos puros (`config`, `database`, `httpserver`, `telemetry`), sem conhecimento de domínio ou casos de uso.
- **`internal/bootstrap/`**: Composition Root da aplicação (`RunServe`, `RunMigrate`, `RunBootstrapAdmin`, `RunRotateMasterKey`, `RunHealthcheck`).

---

## 2. Direção Permitida das Dependências (Verificada Automaticamente)

As dependências sempre apontam **de fora para dentro** (para `application/port` e `domain/entities`). O teste automatizado [`internal/arch_test.go`](../internal/arch_test.go) falha `go test ./...` caso qualquer violação seja introduzida:

| Camada | Pode importar | Proibido importar |
|---|---|---|
| `domain/entities/*` | stdlib, `uuid`, outros pacotes de `domain/entities`, `shared` | `application`, `adapters`, `infrastructure`, `bootstrap`, `testsupport`, `pgx`, `net/http`, `zitadel/oidc`, `go-jose`, `pquerna/otp`, `goose` |
| `application/*` | `domain/entities`, `application/port`, `shared` | `adapters`, `infrastructure`, `bootstrap`, `testsupport`, `pgx`, `net/http`, `zitadel/oidc`, `go-jose`, `pquerna/otp`, `goose` |
| `adapters/inbound/*` | `application/port`, `domain/entities`, `shared`, `infrastructure/telemetry`, `web/*` | `adapters/outbound`, `infrastructure/database`, `bootstrap`, `testsupport`, `pgx` |
| `adapters/outbound/*` | `application/port`, `domain/entities`, `infrastructure/*`, `shared` | `adapters/inbound`, `bootstrap`, `testsupport` |
| `infrastructure/*` | stdlib, drivers/libs externas, `shared`, `migrations` | `domain`, `application`, `adapters`, `bootstrap`, `testsupport` |
| `shared/*` | stdlib, bibliotecas técnicas puras | `domain`, `application`, `adapters`, `infrastructure`, `bootstrap`, `testsupport` |
| `testsupport/*` | Exclusivamente testes (`*_test.go`) | Não pode ser importado por código de produção em nenhuma camada |
| `cmd/*` | stdlib, `internal/bootstrap` | Qualquer outro pacote de `internal/` |

---

## 3. Composição e Injeção de Dependências no `bootstrap`

Toda injeção de dependências é **explícita via construtores** (e structs `Deps` tipadas quando há múltiplas portas). Não existem frameworks de DI, singletons mutáveis, Service Locators nem setters opcionais (`Set...`).

1. `bootstrap.RunServe()` carrega `config.Config`, inicializa `telemetry.NewLogger` e `telemetry.NewMetrics` e abre `*pgxpool.Pool`.
2. Instancia os adapters outbound (`postgres.NewTxManager`, `crypto.*`, `imaging.NewLogoSanitizer`, `ratelimit.{NewKeyHasher,NewMemoryLimiter,NewPostgresLimiter,NewHybridLimiter}` com janitor em memória a cada 15 s, `httpclient.*`, `mail.NewSMTPSender` opcional e `postgres.New*Repository`).
3. Instancia os casos de uso (`audit`, `realm`, `admin`, `client`, `key`, `identity`, `notify`, `maintenance`, `auth/{service,mfa,recovery,verification}`), passando apenas interfaces.
4. Instancia os handlers inbound (`adminhttp.NewHandler`, `authhttp.NewHandler`, `managementhttp.NewHandler`, `inboundoidc.NewMultiRealmHandler`, `inboundhttp.NewRouter`). O handler de gerenciamento entra no provedor OIDC por `ProviderConfig.Management`.
5. Sobe os listeners HTTP/metrics, o janitor de retenção (`maintenance`, a cada 15 min) e o worker assíncrono do outbox (a cada 5 s) com graceful shutdown.

### Transações e Isolamento Multi-Realm (RLS)

Os casos de uso coordenam atomicidade (por exemplo, criação de usuário + registro de auditoria) por meio de `outbound.TxManager`:

- `WithinRealm(ctx, realmID, fn)` abre uma transação com `set_config('identra.realm_id', realmID, true)` e propaga a transação no `ctx`.
- Qualquer repositório PostgreSQL (inclusive `AuditRepository.Record`) chamado dentro de `fn` reutiliza automaticamente a mesma transação e a mesma política RLS; fora de `fn`, abre sua própria transação isolada.
- Nos casos de uso, `txaudit.InRealm(ctx, tx, realmID, fn)` e `txaudit.Record(ctx, audit, ev)` encapsulam esse padrão e aceitam `TxManager` e `AuditUseCase` nulos (executam `fn` direto e não gravam auditoria).
- No `/token`, `reqmemo.With(ctx)` faz o client, o titular das claims e a chave de assinatura serem lidos uma única vez por requisição. Só resultados bem-sucedidos são memorizados, e apenas enquanto a requisição dura.
- Em testes unitários, `fakes.TxManager` executa `fn(ctx)` diretamente em memória, permitindo testar 100% dos casos de uso sem banco de dados.
- **Regra de uma conexão por requisição.** Um caminho de requisição nunca pede uma segunda conexão ao pool enquanto segura outra.
  - Leituras de tabelas sem RLS feitas dentro de uma transação vinculada (por exemplo, `realms`) usam `database.Reader(ctx, pool)`, que reaproveita a transação do `ctx`.
  - A aceitação de credenciais de client usa `ClientKeyLookup.AcceptWithActiveKey`, que bloqueia a chave, verifica e consome o replay numa única transação (ADR-0010).
  - `WithinIndependentRealmTx` abre sempre uma transação nova. Ela só deve ser usada quando nenhuma outra conexão está presa na mesma goroutine.
  - `TestPostgreSQL19ConcurrencyAbovePoolCapacity` (pool de 2 conexões, 16 requisições concorrentes) protege essa regra.
- **Logotipo do realm e foto de perfil do usuário.** Os bytes do logotipo ficam em `realm_logos` (RLS por realm, `ON DELETE CASCADE`) e os da foto do usuário em `user_avatars` (RLS fail-closed por realm, `ON DELETE CASCADE`, com `public_token` único de 256 bits). As tabelas `realms` (`logo_sha256`) e `users` (`avatar_sha256`, `avatar_public_token`) guardam apenas metadados para versionamento e URLs sem carregar bytes nas consultas comuns ([ADR-0012](adr/0012-personalizacao-e-logotipo-do-realm.md)).

---

## 4. Padrão para Implementar Novas Funcionalidades

1. **Domínio**: Crie/estenda entidades, invariantes e erros em `internal/domain/entities/<domínio>/`.
2. **Ports**: Declare as novas operações necessárias em `internal/application/port/outbound/` e o contrato de entrada em `internal/application/port/inbound/`.
3. **Caso de uso**: Implemente a regra em `internal/application/usecase/<domínio>/` usando `outbound.TxManager` + `inbound.AuditUseCase` (via `txaudit`) quando houver escrita auditável, acompanhado de testes unitários com fakes em memória.
4. **Adapters**: Implemente a persistência/integração em `internal/adapters/outbound/` (com verificação `var _ outbound.Port = (*Impl)(nil)`) e o transporte em `internal/adapters/inbound/`.
5. **Bootstrap**: Conecte as novas dependências em `internal/bootstrap/app.go`.
6. **Validação**: Execute `make test` (`go test -race ./...` com a contagem colorida no final, incluindo `TestArchitectureBoundaries`).

---

## 5. Como Substituir um Adapter Externo (ex.: PostgreSQL, SMTP, Criptografia)

### Exemplo A: Substituir o provedor de e-mail (SMTP -> API HTTP de provedor externo)
1. Crie um novo adapter em `internal/adapters/outbound/mail/` (ou `sendgrid/`, `ses/`) implementando `outbound.EmailSender`.
2. Troque a instanciação em `internal/bootstrap/app.go`.
3. Nenhum arquivo em `domain/`, `application/` ou `adapters/inbound/` precisa ser alterado.

### Exemplo B: Substituir o PostgreSQL por outro banco de dados
Os casos de uso (`internal/application/usecase/*`), o domínio (`internal/domain/entities/*`) e os handlers HTTP (`internal/adapters/inbound/http/*`) permanecem intactos. As mudanças concentram-se em:
1. **`internal/infrastructure/database/`** e **`migrations/`**: conexão, driver e DDL/migrations do novo banco.
2. **`internal/adapters/outbound/<novo-banco>/`**: implementação de `outbound.TxManager`, das interfaces de repositório (`AdminRepository`, `RealmRepository`, `ClientRepository`, `ClientPublicKeyRepository`, `SecurityStoreRepository`, `IdentityRepository`, `KeyStoreRepository`, `MasterKeyRotator`, `AuthRepository`, `MFARepository`, `ActionTokenRepository`, `VerificationTokenRepository`, `OutboxRepository`, `AuditRepository`, `MaintenanceRepository` e `OIDCRepository`) e do store compartilhado de rate limiting (`ratelimit.PostgresLimiter`).
3. **`internal/bootstrap/`**: trocar os construtores `postgres.New*` pelos do novo adapter.

### Limitações Tecnológicas Conhecidas e Justificativas

- **PostgreSQL Row-Level Security (RLS) e Advisory Locks**: O isolamento multi-realm em profundidade (`ENABLE` + `FORCE ROW LEVEL SECURITY` e `pg_advisory_xact_lock`) é um requisito central de segurança do Identra (ADR-0003). Em uma eventual migração para um banco sem RLS nativo, o novo adapter de persistência deverá garantir isolamento equivalente em todas as consultas e transações.
- **`zitadel/oidc/v3` na borda OIDC**: As interfaces `op.Storage` / `op.Client` / `op.AuthRequest` do `zitadel/oidc/v3` continuam encapsuladas exclusivamente nos adapters de protocolo (`internal/adapters/inbound/oidc` e `internal/adapters/outbound/postgres/oidc_repository.go`), mantendo `domain/entities/oidc` e toda a camada `application/` livres da biblioteca.
- **JSON Schema Draft 2020-12 (`santhosh-tekuri/jsonschema/v6`)**: Mantido em `domain/entities/identity` por ser um motor determinístico de validação de invariantes do schema dinâmico em memória, sem I/O ou dependência de infraestrutura.
