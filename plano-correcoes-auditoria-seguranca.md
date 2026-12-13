# Plano — Correções da auditoria de segurança do Identra

> Plano aprovado, mantido aqui e atualizado durante a execução. A seção **Andamento** (ao final) registra status, desvios justificados e evidências.

## Contexto

A auditoria independente (`docs/audits/auditoria-independente-evolucao-seguranca.md`) confirmou que o perfil de segurança (private_key_jwt, DPoP, HTTP Message Signatures, antirreplay, custódia de chaves) está correto, mas encontrou defeitos que impedem a liberação:

- **P1 (alta):** deadlock do pool PostgreSQL. `ClientPublicKeyRepository.WithActivePublicKey` (`internal/adapters/outbound/postgres/client_key_repository.go:141`) mantém uma transação com `FOR SHARE` aberta enquanto o callback chama `ReplayStore.Consume`. Esse método usa `WithinIndependentRealmTx` e pede uma segunda conexão. Os chamadores são `httpsec/client_assertion.go:202` e `httpsec/message_signature.go:111`. Com concorrência maior ou igual ao pool, 100 % das requisições falham no prazo. Como não há deadline por requisição, em produção elas ficam presas indefinidamente.
- **P2 (média):** `POST /api/v1/users` com duplicidade responde 503 em vez de 409. O unique violation aborta a transação de idempotência (`management/idempotency.go:117-146`), e o `Complete` seguinte falha.
- **P3 (média):** o controle estrito de Host e `X-Forwarded-*` não tem contrato de proxy, e o `compose.prod.yml` não define `TRUSTED_PROXIES`. Achado novo nesta análise: o *host split* do roteador (`internal/adapters/inbound/http/router.go:95`) usa `r.Host` cru. O Caddy ≥ 2.11 reescreve `Host` para o upstream em backends HTTPS, então o roteamento admin/público quebraria atrás dele.
- **P4/P5:** documentação desatualizada (`SECURITY.md`, `CHANGELOG`, ADR-0009, guia OIDC) e lacunas de teste.

Decisões já tomadas pelo usuário:

- **TLS nativo opcional no Identra:** proxy → backend em HTTPS com certificado verificado.
- **Caddy** como proxy da topologia de teste: imagem oficial fixada, CA local nativa e `tls_trust_pool` para os backends.
- Os bancos de dev e teste (Identra e api-to-test) podem ser recriados.

Resultado pretendido:

- defeitos corrigidos com testes de regressão permanentes;
- topologia representativa validada;
- api-to-test atualizado;
- documentação coerente;
- novo relatório técnico com nova medição de capacidade.

---

## Etapa 0 — Preparação

1. Copiar este plano para a raiz (`plano-correcoes-auditoria-seguranca.md`).
2. Registrar a baseline com `GOTOOLCHAIN=go1.27.5`: `go build`, `go vet`, `go test -race ./...` e integração em um PostgreSQL 19 descartável.
3. Antes de qualquer operação destrutiva, confirmar o ambiente pelo nome do container e pela DSN (`identra-postgres` em `127.0.0.1:5435`, banco `identra`, e o SQLite do api-to-test). Só então recriar.

## Etapa 1 — P1: deadlock do pool (prioridade alta)

**Solução (adotada; a sugestão da auditoria foi refinada).** A consulta da chave, a verificação criptográfica e o registro antirreplay passam a ocorrer **numa única transação e numa única conexão**. A lógica fica no repositório, sem passar contexto "mágico" para outro store.

- Substituir `WithActivePublicKey` na porta `ClientKeyLookup` (`httpsec/client_assertion.go:39`, `port/outbound/client_keys.go:38`) por:

  ```go
  AcceptWithActiveKey(ctx, realmID, clientID, purpose, kid,
      verify func(pub *ecdsa.PublicKey, clientRefID uuid.UUID) (oidcentity.ReplayItem, error),
  ) (clientRefID uuid.UUID, thumbprint []byte, err error)
  ```

  O repositório executa, numa mesma transação: `SELECT … FOR SHARE OF k, c`, depois `verify` (só CPU, sem I/O), depois o `INSERT … ON CONFLICT DO NOTHING RETURNING`. Um conflito retorna `oidcentity.ErrReplayDetected`; um erro de banco é indisponibilidade (fail-closed).
- Extrair `consumeReplayTx(ctx, tx, realmID, items...)` em `postgres/security_store_repository.go`. `SecurityStoreRepository.Consume` (que continua independente, usado por DPoP) e `AcceptWithActiveKey` passam a usá-lo, sem duplicar SQL.
- Preservar:
  - a ordem atual (estrutura → criptografia → replay);
  - o lock compatível com a revogação (a revogação espera o commit);
  - a imunidade ao rollback do negócio, porque a verificação continua ocorrendo antes de `tx.WithinRealm` no `/token` e na gestão. Isso será documentado no comentário do método.
- `message_signature.go`: validar o `Content-Digest` sobre o corpo **antes** de abrir a transação. Assim, nenhuma conexão fica presa durante a leitura de rede. Dentro do `verify` ficam apenas `httpsign.VerifyRequest` e a montagem do `ReplayItem`.
- Atualizar o fake `internal/testsupport/fakes/security.go` e o `memKeyLookup` de `httpsec/client_assertion_test.go`. Manter `LookupActivePublicKey`, usado em testes.
- **Deadline por requisição:** middleware no `router.go` (`requestContextAndLogMiddleware` ou novo) com `context.WithTimeout` de 20 s, menor que o `WriteTimeout` de 30 s. Probes ficam de fora. O pgx respeita o contexto no acquire e nas queries, então nada fica bloqueado indefinidamente.
- **Pool:** sem nova variável de ambiente. Documentar `pool_max_conns` na DSN (padrão `max(4, NumCPU)`, confirmado via Context7 pgx) e o dimensionamento.
- **Varredura diagnóstica:** rodar toda a suíte de integração uma vez com `pool_max_conns=1` para detectar outros acquires aninhados em caminhos de requisição (ex.: `sendVerification` dentro da transação de idempotência, que muda o escopo para global-notify). Corrigir o que for encontrado.
- **Testes permanentes** (`tests/integration/pool_concurrency_test.go`): pool dedicado com `MaxConns=2` e concorrência 16, cada requisição com deadline de 5 s, cobrindo:
  - `client_credentials` (assertion);
  - `/introspect`;
  - `/revoke` confidencial;
  - leitura de gestão assinada;
  - refresh confidencial.

  Todas devem retornar 200 dentro do prazo. Manter também o teste de revogação concorrente com ordem observável. Adicionar um teste unitário do middleware de deadline.

## Etapa 2 — P2: idempotência × conflitos

**Solução:** persistir somente respostas **2xx**. Para `≥ 400`, descartar a transação inteira (com o slot reservado) e devolver a resposta, generalizando o `errDiscardIdempotentResponse` atual.

- **Justificativa:**
  - 4xx não produz efeito a preservar;
  - o draft IETF `draft-ietf-httpapi-idempotency-key-header` trata a nova tentativa após um 4xx como requisição nova;
  - evita savepoints e mudanças no `database`;
  - o retry após um 201 continua recebendo o 201 armazenado.
- **Corridas:** a concorrência com a mesma chave continua serializada pela PK (o segundo espera o primeiro). Se o primeiro faz rollback, o segundo executa, sem duplicidade, porque o primeiro não teve efeito.
- **Verificar** se algum handler de criação retorna `≥ 400` *após* ter efeito. Hoje `createUser` e `createClient` não fazem isso; `sendVerification` só altera um campo da resposta.
- **Testes de integração** (estender `management_api_test.go`):
  - `POST /users` duplicado → 409;
  - `POST /clients` duplicado (fixture com `clients:write`) → 409;
  - retry da mesma chave após 409 → 409, sem linha residual em `idempotent_operations`;
  - chave reutilizada com payload diferente → 409 `idempotency_conflict` (mantido);
  - concorrência com a mesma chave → um único efeito;
  - criação de usuário não verificado via gestão → e-mail de verificação enfileirado (cobre a suspeita da etapa 1).
- **Teste unitário** em `management/idempotency_test.go`: uma resposta 4xx não é armazenada.

## Etapa 3 — Proxy reverso e TLS no Identra

1. **Host split confiável** (`router.go`): usar a mesma regra de `httpsec.ExtractPublicTarget`, ou seja, `X-Forwarded-Host` apenas de peer em `TRUSTED_PROXIES` e, fora disso, `Host`. Extrair um helper em `httpsec/target.go` (ex.: `EffectiveAuthority(r, trustedProxies)`) reutilizado pelo roteador. Os controles estritos não são flexibilizados.
2. **TLS nativo opcional:**
   - `TLS_CERT_FILE` e `TLS_KEY_FILE` em `internal/infrastructure/config/config.go`: ambos ou nenhum, validados no start;
   - `ListenAndServeTLS` com `MinVersion` TLS 1.2 em `internal/bootstrap/app.go` e `httpserver/server.go`;
   - em produção sem TLS, apenas um aviso no log (o modo continua opcional);
   - métricas continuam em HTTP no loopback;
   - rotação de certificado por restart, documentada.
3. **Healthcheck** (`internal/bootstrap/cli.go:158`): com TLS ativo, usar HTTPS e aceitar **exatamente** o certificado folha configurado (pin dos bytes do `TLS_CERT_FILE`), sem desligar a verificação de forma genérica.
4. **`compose.prod.yml` e `.env.example`:**
   - `TRUSTED_PROXIES` obrigatório (`${TRUSTED_PROXIES:?…}`);
   - secrets de TLS do backend;
   - porta interna HTTPS.
5. **Testes:**
   - unitários de config (par incompleto, arquivo inválido);
   - router com `X-Forwarded-Host` vindo de proxy confiável e não confiável;
   - healthcheck com pin;
   - servidor TLS real em teste (`httptest.NewUnstartedServer` + certificado gerado).

## Etapa 4 — Topologia representativa com Caddy

Arquivos novos em `deploy/caddy/` (exemplo testado; o Identra não depende dele):

- `compose.yml`:
  - `postgres:19` limpo, migrator, `identra-1` e `identra-2` construídos do código local;
  - redes privadas (`internal: true` para os backends, sem portas publicadas);
  - Caddy na rede pública com IP fixo, que entra em `TRUSTED_PROXIES`.
- `Caddyfile`:
  - imagem **`caddy:2.11.4`** fixada por tag e digest, conferidos no pull;
  - `tls internal` (CA local nativa) para `sso.identra.test` e `admin.identra.test`;
  - `reverse_proxy https://identra-1:8443 https://identra-2:8443` com `transport http { tls_trust_pool file /certs/backend-ca.pem }`;
  - SNI pelo nome do upstream;
  - `health_uri /healthz`;
  - `lb_try_duration` curto (retry apenas em falha de conexão);
  - `lb_retry_match` configurado para **não** repetir requisições após o round-trip, porque o replay de DPoP ou da assinatura seria recusado e a operação poderia já ter ocorrido. A sintaxe será conferida com `caddy validate`.
- `scripts/topology-certs.sh` (openssl): CA dos backends e certificados `identra-1` e `identra-2` com SAN. A CA local do Caddy é exportada de `/data/caddy/pki/authorities/local/root.crt` para os clientes.

**Comportamentos do Caddy a observar** (Context7):

- desde a v2.11, reescreve `Host` para upstreams HTTPS e envia `X-Forwarded-Host`, `X-Forwarded-Proto` e `X-Forwarded-For`, ignorando os valores recebidos do cliente;
- por padrão, faz retry só de GET após falha de round-trip.

**Testes na topologia (script e test Go opt-in, sem `--insecure` nem `InsecureSkipVerify`):**

- clientes Go e curl com a CA do Caddy (`SSL_CERT_FILE` / `--cacert`); o Caddy valida os backends pela CA própria;
- discovery, `/authorize`, `/token` (nonce e assertion), UserInfo, introspecção, gestão assinada GET/POST/PATCH com digest, e console admin pelo host admin;
- replay da mesma requisição assinada contra as duas instâncias (uma aceitação);
- `X-Forwarded-*` e `Host` forjados pelo cliente;
- caminhos ambíguos (`//`, `%2F`, `%2e%2e`, `\`), query vazia e repetida;
- cabeçalhos estruturados preservados por HTTP/2 → upstream;
- queda de uma instância (health check e failover sem repetir POST).

**Navegador:**

- Chromium (Playwright) com `HOME` temporário e NSS db (`certutil` de um container `alpine` com `nss-tools`) confiando na CA local, **sem** `--ignore-certificate-errors`;
- login, consentimento, refresh, UserInfo e chamadas à API Go com DPoP.

**Relógio:** documentar NTP (desvio menor que 5 s entre instâncias e clientes). Não é testável localmente além de uma verificação pontual.

## Etapa 5 — api-to-test (`/home/diogo/DEV/api-to-test`)

Revisão integral com foco em fluxos, tokens, DPoP/nonce, autenticação do client, TLS e erros. Ajustes já identificados:

- **Makefile:**
  - os alvos `create-user` e `list-users` enviam `Bearer` (incompatível);
  - a mensagem `make env` cita `IDENTRA_CLIENT_SECRET`;
  - o realm padrão é `api-to-test`, mas o README usa `dr-familia`.

  Remover ou atualizar esses pontos.
- **Inconsistência de renovação e escopo:** o README cita `offline_access` e a renovação automática; `web/.env.example` não tem `offline_access`; `src/config.ts` tem. Alinhar.
- **Insomnia legados:** remover `docs/insomia/`, que é obsoleto e enganoso (o README já desaconselha).
- **TLS via Caddy:** configuração e documentação da confiança na CA (`SSL_CERT_FILE` para o Go; NSS db ou instalação da CA para o navegador). URLs `https://sso.identra.test`.
- **`CreateUser`:** tratar 409 de forma distinta (conflito, não "rejeição genérica").
- **Live qualification:** adicionar modo de carga **sustentada** (`IDENTRA_LIVE_DURATION`, taxa e workers), respeitando o limitador (gestão: 1.200/min por IP e 600/min por realm/IP por instância).
- **Verificar:** introspecção (respostas 429/503), JWKS, `htu` e `API_PUBLIC_BASE_URL`, mapeamento de erros e `go test -race`, `vet`, `govulncheck`, `npm audit`, lint e build da SPA.

Nenhuma flexibilização no Identra por causa do api-to-test.

## Etapa 6 — Capacidade e concorrência (nova medição)

- **Capacidade do núcleo (in-process, opt-in):** novo `tests/integration/capacity_test.go` (`IDENTRA_CAPACITY=1`):
  - PostgreSQL real, sem limitador, handlers reais (token, introspecção, gestão assinada);
  - varredura de workers (8 → 256) e pools (4, 12, 24);
  - janelas sustentadas (≥ 60 s por ponto);
  - registro de p50/p95/p99, erros, throughput, `pool.Stat()` (espera de acquire) e CPU.
  - Critério: zero deadlocks; degradação gradual (latência crescente, não falha total); o ponto de saturação fica identificado.
- **Topologia (Caddy + 2 instâncias):** carga sustentada (≥ 10 min) abaixo do limitador via api-to-test. Coletar `docker stats`, `pg_stat_activity`, tamanho e limpeza de `replay_nonces` e a recuperação após o pico.
- Registrar baseline e resultados no relatório. Os números antigos (44/45 workers) serão marcados como inválidos.

## Etapa 7 — Documentação

- **`SECURITY.md`:** perfil atual (private_key_jwt, DPoP, assinaturas HTTP, custódia, TLS do backend, proxies) em vez de `client_secret_basic` e da rotação de segredos.
- **`CHANGELOG.md`:** entradas da evolução e destas correções. Corrigir a linha `client_secret_basic`.
- **ADR-0009:** atualizar o contrato vigente. Novo **ADR-0010** (perfil de segurança: autenticação de client, DPoP, nonce, assinaturas HTTP, antirreplay e idempotência), substituindo a referência ao arquivo de plano como norma.
- **`docs/OPERATIONS.md`:**
  - contrato de proxy reverso (Host / `X-Forwarded-Host`, `TRUSTED_PROXIES`, `proxy_pass` sem reescrita de caminho, cabeçalhos assinados intactos, sem compressão de requisição, sem retry de POST);
  - TLS do backend;
  - `pool_max_conns` e deadline;
  - NTP;
  - Caddy como exemplo testado;
  - guia de **integração de aplicações OIDC** (`dpop_jkt`, `use_dpop_nonce`, `typ` e `aud` da assertion, `token_type=DPoP`, refresh público e confidencial, UserInfo, introspecção, revogação, erros).
- **Demais:** `README.md` (variáveis TLS), `docs/TESTE-INTEGRACAO.md` (topologia Caddy), `docs/ARCHITECTURE.md` (se mudar a porta de chaves), `api/openapi.yaml` (revisão). Varredura por `client_secret`, `Bearer` e `Basic` em `docs/`, `api/` e na raiz.
- **`docs/audits/`:** atualizar `security-evolution-status.md` (capacidade invalidada e substituída) e criar `docs/audits/relatorio-correcoes-auditoria.md` (relatório final).

## Etapa 8 — Validação final

Todos os comandos com `GOTOOLCHAIN=go1.27.5`:

- **Identra:**
  - `go build`, `go vet`, `go test -race ./...`;
  - integração com PostgreSQL 19 limpo (`-race`), incluindo os novos testes de regressão;
  - suíte de integração uma vez com `pool_max_conns=1`;
  - E2E;
  - fuzz (alvos existentes mais novos alvos para `DPoPVerifier.Verify` e `ClientAssertionVerifier.Verify`, 30 s cada);
  - `govulncheck` de módulo e binário, `go mod verify`;
  - `npm audit`, check e build do admin.
- **Migrations:** `migrate` up num banco vazio, down/up de `00014`–`00016` e start limpo das duas instâncias. Ajustar migrations só se surgir inconsistência; não há mudança prevista.
- **Topologia Caddy:** testes da etapa 4, navegador real com CA confiada e replay entre instâncias.
- **api-to-test:** `go test -race`, `vet`, `govulncheck`, `npm audit`, lint e build, qualificação live via Caddy (leitura, escrita idempotente, isolamento, replay entre instâncias e carga sustentada).
- **Prova de correção:** os testes que comprovaram P1 e P2 (pool pequeno com alta concorrência; duplicidade na criação) passam a ser permanentes e falham no código antigo. Isso será verificado com `git stash` ou checkout do commit anterior.
- **Relatório final:**
  - correções e decisões;
  - evidências;
  - capacidade;
  - situação do api-to-test;
  - documentação;
  - pendências.

  Separar claramente o que foi **comprovado por teste** do que **depende da infraestrutura real**: proxy e CA corporativos, rede, NTP, HA do PostgreSQL e carga de produção.

## Arquivos críticos

- `internal/adapters/outbound/postgres/{client_key_repository.go,security_store_repository.go}`
- `internal/adapters/inbound/httpsec/{client_assertion.go,message_signature.go,target.go}`
- `internal/application/port/outbound/client_keys.go`, `internal/testsupport/fakes/security.go`
- `internal/adapters/inbound/http/management/idempotency.go`, `internal/adapters/inbound/http/router.go`
- `internal/infrastructure/{config/config.go,httpserver/server.go}`, `internal/bootstrap/{app.go,cli.go}`
- `compose.prod.yml`, `.env.example`, novo `deploy/caddy/*`, `scripts/topology-certs.sh`
- `tests/integration/{pool_concurrency_test.go,management_api_test.go,capacity_test.go}`
- Docs: `SECURITY.md`, `CHANGELOG.md`, `docs/OPERATIONS.md`, `docs/adr/0009*`, novo `docs/adr/0010*`, `README.md`, `docs/TESTE-INTEGRACAO.md`
- api-to-test: `Makefile`, `README.md`, `web/.env.example`, `web/src/config.ts`, `internal/adapters/identra/{management.go,live_qualification_test.go}`, `docs/insomia/` (remoção)

## Preservado sem alteração

Ordem das verificações, fail-closed, namespaces de replay, unicidade de thumbprint por realm, regras do refresh público e confidencial, checagem viva de permissões na gestão, custódia com delegação explícita, RLS e isolamento entre realms, ausência de secrets, Basic e Bearer.


---

## Andamento

| Etapa | Status | Notas |
|---|---|---|
| 0 | Concluída | PostgreSQL 19 descartável em `127.0.0.1:5499` para os testes; o banco de dev (`identra-postgres`, 5435) não foi tocado. |
| 1 — P1 | Concluída | `AcceptWithActiveKey`, com chave, verificação e antirreplay em 1 transação e 1 conexão. Digest antes da transação. Deadline de 20 s por requisição. **Achado novo** (varredura com pool = 1): `POST /users` lia `realms` por fora da transação de idempotência (2ª conexão). Corrigido com `database.Reader`, que usa a transação vinculada. Teste permanente `TestPostgreSQL19ConcurrencyAbovePoolCapacity` (pool 2, 16 concorrentes, 5 caminhos) **falha no código antigo** (503 após 5 s) e passa no novo. |
| 2 — P2 | Concluída (com desvio) | **Desvio:** descartar todo 4xx apagaria a auditoria de negação gravada na mesma transação (`management.access_denied` em `POST /clients` com conta de serviço). Adotado: descartar só quando o PostgreSQL abortou a transação (`TxStatus 'E'` → `ErrIdempotencyTxAborted`) ou em 5xx; os demais 4xx continuam registrados. O teste falha no código antigo (503) e passa no novo (409; nada registrado; nova tentativa reexecuta). Observação: `client_id` duplicado responde 412 `client_conflict` (mapeamento anterior, mantido). |
| 3 | Concluída | `httpsec.EffectiveHost` no host split. TLS opcional (`TLS_CERT_FILE`/`TLS_KEY_FILE`, TLS ≥ 1.2, validado no start). Healthcheck HTTPS que confia só no certificado configurado. `TRUSTED_PROXIES` obrigatório no `compose.prod.yml`. **Achado novo:** caminhos não canônicos (`//`, `/./`) recebiam 307 do `ServeMux` antes de `ValidatePathSafety`. Agora a resposta é 400 no roteador. |
| 4 | Concluída | `deploy/caddy/` (Caddy 2.11.4 por digest, CA local, `tls_trust_pool`, round robin, health checks ativos e passivos, sem reenvio após o round trip). `tests/topology` (9 testes) passa com TLS verificado, réplica entre instâncias, cabeçalhos forjados, caminhos ambíguos, concorrência e failover. |
| 5 — api-to-test | Concluída | `CreateUser` distingue `409` (`ErrIdentraUserConflict`) e `429`. Qualificação live: a réplica agora passa pela mesma porta de entrada, em vez de um backend HTTP exposto, e há um modo de carga sustentada (`IDENTRA_LIVE_DURATION`/`RATE`). Makefile: alvos Bearer e mensagem de segredo removidos, realm padrão alinhado, `SSL_CERT_FILE`. `.env.example` ganhou `API_PUBLIC_BASE_URL`; `web/.env.example` ganhou `offline_access`. `docs/insomia/` removido. README com a topologia TLS. Nenhuma exceção no Identra. Validado: `go test -race`, `vet`, `govulncheck`, `npm audit`, lint e build; qualificação live pelo Caddy; navegador real. |
| 6 — capacidade | Concluída | `TestPostgreSQL19Capacity`: 27 pontos (pools 4, 12 e 24; 8, 64 e 256 workers; 60 s), 1,82 milhão de requisições, 0 falhas, degradação gradual. Topologia: 12 min a 12 req/s, 8.639 leituras assinadas, 0 falhas, p99 15,3 ms. A limpeza de replay foi observada. Ver o relatório §4. |
| 7 — documentação | Concluída | ADR-0010 (perfil de clients), ADR-0011 (proxy/TLS), ADR-0009 atualizado, `SECURITY.md`, `CHANGELOG.md`, `OPERATIONS.md` §10, `docs/INTEGRACAO-OIDC.md` (novo), `README.md`, `TESTE-INTEGRACAO.md` §5, `ARCHITECTURE.md` (regra de uma conexão), `management-openapi.yaml` (idempotência e conflitos), `security-evolution-status.md` (capacidade antiga invalidada). |

Desvios e achados adicionais registrados durante a execução:

- **Idempotência.** Não se adotou "registrar só 2xx" (Etapa 2), porque isso desfaria a auditoria de negação. Ver a Etapa 2.
- **Segundo acquire aninhado.** Encontrado pela varredura com pool = 1: a leitura de `realms` dentro da transação de idempotência. Corrigido com `database.Reader`.
- **Falhas esperadas da varredura com pool = 1.** Três falhas são esperadas por desenho:
  - o bootstrap concorrente precisa de várias conexões e de uma tabela de administradores vazia;
  - `security_phase1` chama `Consume` dentro de `WithinRealm` de propósito, para provar a independência do replay;
  - o teste de pool verifica `MaxConns=2`.
- **Caminhos não canônicos.** Antes recebiam `307` do `ServeMux`; agora recebem `400` no roteador.
- **`client_id` duplicado.** Responde `412 client_conflict`, mapeamento anterior que foi mantido e documentado na OpenAPI.
- **Failover no Caddy.** Precisou de `dial_timeout 2s` e `fail_duration 30s`: o DNS de um container parado esgotava o `lb_try_duration`.
- **CA local exportada.** Saía com modo 0600; agora é 0644, porque é material público.
- **Saudação da SPA de referência.** Mostra o `sub` quando o realm não mapeia as claims padrão para o ID token. É configuração do realm, não defeito.
| 8 — validação final | Concluída | Fuzz (9 alvos × 30 s), `govulncheck` do módulo e do binário, `go mod verify`, admin (`audit`, `check`, `build`), migrations up/down/up em banco limpo, `-race` em unit, E2E e integração em banco recriado, topologia e navegador. Relatório final: `docs/audits/relatorio-correcoes-auditoria.md`. |
