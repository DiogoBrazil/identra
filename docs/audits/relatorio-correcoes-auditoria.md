# Relatório técnico — Correções da auditoria independente de segurança

> **Registro histórico (2026-12-13).** Os documentos de planejamento referenciados abaixo (`plano-evolucao-seguranca-identra.md` e `plano-correcoes-auditoria-seguranca.md`) foram consolidados nos ADRs e removidos do repositório. Em 2026-12-15, o rate limiting multi-instância e a configuração do `Caddyfile` evoluíram para o modelo híbrido descrito no [ADR-0014](../adr/0014-rate-limiting-hibrido.md) (ver também [auditoria-bughunter-2026-12-15.md](auditoria-bughunter-2026-12-15.md)).

- **Data:** 2026-12-13
- **Base:**
  - [auditoria-independente-evolucao-seguranca.md](auditoria-independente-evolucao-seguranca.md);
  - `plano-evolucao-seguranca-identra.md`;
  - plano de execução em `plano-correcoes-auditoria-seguranca.md`.
- **Toolchain:** Go 1.27.5 (fixada no Dockerfile e na CI), PostgreSQL 19, Caddy 2.11.4 (fixado por
  digest), Chromium 1248 (Playwright).
- **Escopo:** Identra (branch `adds-increased-security`) e a aplicação de referência
  `api-to-test`.

## 1. Resumo

| Achado | Severidade | Situação | Prova |
|---|---|---|---|
| P1 — deadlock do pool na aceitação de assertion e assinatura HTTP | Alta | **Corrigido** | Teste permanente falha no código anterior (8×–16× `503` após o prazo) e passa no novo. Capacidade medida sem falhas. |
| P1b — segundo acquire aninhado em `POST /users` (leitura de `realms`), achado novo | Alta | **Corrigido** | Varredura com pool = 1; o subteste `idempotent_management_create` falha sem a correção. |
| P2 — `503` em vez de `409` na criação duplicada | Média | **Corrigido** | O teste falha no código anterior (`503`) e passa no novo (`409`, nada registrado). |
| P3 — contrato de proxy, `TRUSTED_PROXIES` e separação de hosts com `Host` reescrito | Média | **Corrigido e documentado** | Topologia Caddy + 2 instâncias, TLS verificado nos dois saltos, 9 testes e navegador real. |
| P3b — caminhos não canônicos redirecionados (`307`) em vez de recusados, achado novo | Baixa | **Corrigido** (`400`) | Teste do roteador e da topologia. |
| P4 — documentação | Baixa | **Corrigido** | ADR-0010 e ADR-0011 (novos), ADR-0009, `SECURITY.md`, `CHANGELOG.md`, runbook §10, guia OIDC. |
| P5 — lacunas de teste | Baixa | **Corrigido** | Concorrência acima do pool, conflitos na idempotência, fuzz dos verificadores, capacidade, topologia. |

Nenhum controle de segurança foi flexibilizado. Permanecem iguais:

- a ordem das verificações e o comportamento fail-closed;
- os namespaces de replay separados;
- o isolamento de chaves por finalidade e client;
- as regras de refresh;
- a checagem viva de permissões;
- a custódia de chaves com delegação;
- o RLS;
- a ausência de segredos, Basic e Bearer.

O api-to-test foi adequado ao Identra, sem nenhuma exceção no Identra.

## 2. Correções e decisões

### 2.1 P1 — Pool, transações e prazos

- **Causa.** `WithActivePublicKey` mantinha uma transação com `SELECT … FOR SHARE` enquanto o
  callback chamava `ReplayStore.Consume`, que abria uma **segunda** conexão
  (`WithinIndependentRealmTx`). Com concorrência maior ou igual ao pool, todas as requisições
  ficavam esperando (hold-and-wait).
- **Correção.** A porta `ClientKeyLookup` passou a oferecer `AcceptWithActiveKey(ctx, realm,
  client, purpose, kid, verify)`. Numa única transação e conexão, ela faz:
  1. o lock da chave e do client;
  2. o `verify` (só CPU);
  3. o `INSERT … ON CONFLICT DO NOTHING RETURNING` do replay, extraído em `consumeReplayTx` e
     compartilhado com `SecurityStoreRepository.Consume`, sem SQL duplicado.

  O `Content-Digest` é validado **antes** de abrir a transação, para que nenhuma conexão fique
  presa durante a leitura de rede.
- **Avaliado e preservado:**
  - a ordem estrutura → criptografia → replay;
  - o lock compatível com a revogação (a revogação espera o commit);
  - a imunidade ao rollback do negócio: a aceitação continua independente e confirmada antes de
    `WithinRealm` em `/token` e na gestão;
  - erro de banco igual a indisponibilidade, sem conceder nada.

  Os chamadores de `DPoPVerifier.Verify` e de `authenticateBackchannelClient` foram revisados:
  todos rodam antes de qualquer `WithinRealm`.
- **Achado novo (P1b).** Uma varredura de toda a suíte de integração com `MaxConns=1` no pool do
  runtime revelou que `createUser` lia `realms` pelo pool dentro da transação de idempotência.
  `database.Reader(ctx, pool)` agora devolve a transação vinculada ao contexto. A varredura teve
  outras 3 falhas, todas esperadas por desenho:
  - o bootstrap concorrente de administrador exige conexões simultâneas;
  - um teste chama `Consume` dentro de `WithinRealm` de propósito, para provar a independência
    do replay;
  - o teste de pool confere `MaxConns=2`.
- **Prazo por requisição.** Um middleware aplica `context.WithTimeout` de 20 s
  (`router.RequestDeadline`), menor que o `WriteTimeout` de 30 s. O pgx respeita o contexto no
  acquire e nas queries, então nada fica preso indefinidamente.
- **Pool.** Não há nova variável. `pool_max_conns` na DSN (padrão `max(4, CPUs)`) foi
  documentado no runbook §10.

### 2.2 P2 — Idempotência × conflitos de negócio

- **Decisão (desvio justificado da sugestão da auditoria).** "Registrar apenas 2xx" foi
  descartado: a recusa de permissão (`403`) em `POST /clients` grava `management.access_denied`
  na **mesma** transação, e descartar todo `4xx` apagaria essa auditoria.
- **Adotado:**
  - descartar a transação inteira, com a reserva da chave, quando a resposta for `5xx` (como
    antes);
  - descartar também quando o PostgreSQL abortou a transação (`TxStatus 'E'`, por exemplo
    `unique_violation`) e o handler respondeu `4xx`. `Complete` detecta isso e devolve
    `ErrIdempotencyTxAborted`; o Identra devolve o erro real (`409`) sem registro;
  - os demais `4xx` continuam registrados e reproduzidos.

  Não há savepoints nem mudanças no `database`.
- **Corridas.** A mesma chave em paralelo continua serializada pela chave primária. Quando o
  primeiro pedido desfaz a transação, o seguinte executa sem duplicidade: 4 requisições
  concorrentes com e-mail duplicado deram 4 × `409` e 0 linhas em `idempotent_operations`.
- **Observação mantida.** `client_id` duplicado responde `412 client_conflict` (mapeamento
  anterior, compartilhado com conflito de versão). Isso foi documentado na OpenAPI e não foi
  alterado.

### 2.3 P3 — Proxy, TLS e produção

- **Separação de hosts.** O roteamento entre admin e público usa `httpsec.EffectiveHost`, que só
  lê `X-Forwarded-Host` vindo de `TRUSTED_PROXIES`, a mesma regra da verificação de
  assinaturas. Sem isso, o Caddy ≥ 2.11, que reescreve `Host` para o upstream HTTPS, quebraria a
  separação.
- **Caminhos.** Caminhos não canônicos recebem `400` no roteador, em vez do `307` do `ServeMux`.
- **TLS nativo opcional** (decisão do usuário):
  - `TLS_CERT_FILE` e `TLS_KEY_FILE`, validados na partida (par, legibilidade, correspondência,
    validade);
  - TLS ≥ 1.2;
  - healthcheck HTTPS que confia só no certificado configurado;
  - aviso em produção sem TLS.
- **`compose.prod.yml`:** `TRUSTED_PROXIES` obrigatório e secrets de TLS.
- **Topologia `deploy/caddy/`:**
  - `caddy:2.11.4@sha256:0c99…9b52` com `tls internal`;
  - `identra-1` e `identra-2` em HTTPS, certificados de uma CA própria de backend, verificados
    por `tls_trust_pool`, com SNI e nome do upstream;
  - PostgreSQL 19;
  - redes `edge`, `backend` (interna) e `data` (interna). Só o Caddy publica porta.
- **Comportamentos do Caddy verificados** (Context7 e documentação oficial):
  - reescrita automática de `Host` para upstream HTTPS;
  - `X-Forwarded-*` definidos pelo próprio Caddy, ignorando os do cliente;
  - `tls_server_name` padrão igual ao host do upstream;
  - reenvio padrão só de `GET` (desligado com ``lb_retry_match expression `false` ``).
- **Ajuste de failover encontrado no teste.** `dial_timeout 2s` e `fail_duration 30s`: a
  resolução DNS de um container parado consumia todo o `lb_try_duration`.

## 3. Evidências

> Todos os comandos usaram `GOTOOLCHAIN=go1.27.5`. Os bancos usados são descartáveis: o container
> `identra-fix-pg` (porta 5499) e o PostgreSQL da topologia. O banco de desenvolvimento
> (`identra-postgres`, 5435) não foi tocado.

### 3.1 Testes automatizados (Identra)

| Verificação | Resultado |
|---|---|
| `go build ./...`, `go vet ./...`, `gofmt` | OK |
| `go test -race ./internal/... ./tests/e2e/...` | OK |
| Integração PostgreSQL 19, `-race`, banco recriado do zero | **33 testes de topo passaram (51 resultados `PASS` contando subtestes); 1 pulado** (capacidade, opt-in) |
| `TestPostgreSQL19ConcurrencyAbovePoolCapacity` (pool 2, 16 concorrentes, 5 caminhos) | Passa: 29–108 ms por subteste. **No código anterior, falha nos 4 caminhos** (`503` após 5 s, worktree de `HEAD`). |
| Bloco P2 em `TestPostgreSQL19ServiceAccountManagementAPI` | Passa. **No código anterior, falha** (`503 "Idempotency persistence is unavailable"`). |
| Varredura de toda a suíte com pool = 1 | 1 defeito real (P1b), corrigido; 3 falhas esperadas por desenho (§2.1) |
| Migrations | 16 aplicadas em banco limpo; `DownTo(13)` (16 → 14) e `Up`, com hash de `pg_dump --schema-only` idêntico antes e depois. Partida limpa das duas instâncias na topologia. |
| Fuzz, 30 s por alvo, 9 alvos (inclui os novos `FuzzClientAssertionVerify` e `FuzzDPoPVerify`) | Todos OK, sem crash e sem corpus novo |
| `govulncheck` do módulo e do binário (`go1.27.5`), `go mod verify` | "No vulnerabilities found" nos dois modos; "all modules verified" |
| Console admin: `npm audit`, `npm run check`, `npm run build` | 0 vulnerabilidades; 0 erros e 0 avisos (118 arquivos); build idêntico (mesmo hash de assets) |
| Bateria final após todas as mudanças | `build`, `vet` e `gofmt` OK; `-race` em 30 pacotes (unit e E2E) OK; integração em banco recriado com 33/33 de topo OK; topologia 8/8 OK |

### 3.2 Topologia representativa (Caddy + 2 instâncias + TLS verificado)

`make topology-up && TOPOLOGY_FAILOVER=1 make topology-test` executou **9 testes; todos passaram**.

| Caso | Resultado |
|---|---|
| Cliente sem a CA do Caddy | Falha de certificado (Go e Chromium `ERR_CERT_AUTHORITY_INVALID`) |
| Cliente com a CA exportada | `200` via HTTP/2. Nenhum `InsecureSkipVerify`, `--insecure` ou `--ignore-certificate-errors`. |
| Caddy → Identra | HTTPS verificado contra a CA do backend; `identra-1` registra `"tls":true` |
| Separação de hosts com `Host` reescrito | `admin./admin/` → `200`; `sso./admin/` → `404`; discovery no host admin → `404` |
| `client_credentials` com nonce, leitura assinada (com query), `403` sem permissão | OK |
| Criação idempotente e repetição | `201` / `201`, mesmo conteúdo; duplicidade → `409` |
| Réplica idêntica de `GET` e `POST` assinados (round robin entre instâncias) | 4/4 rodadas: primeira entrega aceita, cópia `401`; `POST` copiado `401` |
| `X-Forwarded-Host/Proto/For` forjados pelo cliente | Sem efeito (requisição válida continua `200`) |
| `Host` estrangeiro | Não roteado ao Identra |
| `//`, `%2F`, `%2e%2e`, `\`, `/./` | `400` em todos |
| 48 leituras assinadas concorrentes | 48 × `200` |
| Failover: `identra-2` parado durante 12 `POST`s assinados | 12 × `201`, sem reenvio após o round trip |
| Distribuição | `identra-1`: 102 requisições; `identra-2`: 90 |

**Navegador real** (`make topology-browser`): Chromium 1248 com banco NSS temporário que confia
só na CA do Caddy, e `--host-resolver-rules`. Resultado:

- login, consentimento e callback;
- `authorization_code` com `use_dpop_nonce` e depois `200 token_type=DPoP` com refresh;
- `POST /api/v1/users` `201` e `GET` `200` com `Authorization: DPoP`;
- **refresh automático** depois de cerca de 4 min (`refresh_token` → `use_dpop_nonce` → `200`
  DPoP);
- nova chamada `200`;
- logout.

Na segunda execução, `POST` → `409 user_already_exists`, como esperado.

### 3.3 api-to-test

| Verificação | Resultado |
|---|---|
| `gofmt`, `go vet`, `go test -race ./...`, `govulncheck`, `go mod verify` | OK, sem vulnerabilidades |
| `npm audit`, `oxlint`, build da SPA | 0 vulnerabilidades, lint e build OK |
| Qualificação M2M real pelo Caddy | Criação, repetição idempotente (mesmo `id`), isolamento leitura/escrita, réplica `401`, 200 leituras concorrentes / 16 workers sem falhas (p50 15,7 ms, p95 37,7 ms, p99 50,4 ms) |
| Carga sustentada pelo Caddy | Ver §4.2 |

Ajustes feitos:

- `CreateUser` distingue `409` (conflito) e `429`/`5xx` (indisponível).
- A réplica da qualificação passa pela mesma porta de entrada, em vez de um backend HTTP com
  `X-Forwarded-*` forjados.
- Novo modo sustentado.
- Makefile: alvos Bearer e mensagem de segredo removidos, realm padrão alinhado, suporte a
  `SSL_CERT_FILE`.
- `.env.example` ganhou `API_PUBLIC_BASE_URL`; `web/.env.example` ganhou `offline_access`.
- `docs/insomia/` (Bearer) removido.
- README com a topologia TLS.

Observação: a saudação da SPA mostra o `sub` quando o realm não mapeia as claims padrão para o
ID token. É configuração, não defeito.

## 4. Capacidade

### 4.1 Núcleo, em processo (`TestPostgreSQL19Capacity`)

Os handlers reais (OIDC e gestão) rodam sobre PostgreSQL 19, sem limitador, em carga fechada de
60 s por ponto, numa máquina com 12 CPUs (WSL2). O gerador de carga divide a CPU com o
servidor. `avg_acq_wait` é a espera média por conexão do pool.

| Cenário | Pool | Workers | Requisições | Falhas | req/s | p50 | p95 | p99 | Máx. | Espera média por conexão | CPU do processo |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `client_credentials` (assertion + DPoP + nonce) | 4 | 8 | 26.885 | 0 | 448,0 | 17,5 ms | 20,9 ms | 23,9 ms | 50,4 ms | 1,4 ms | 1,4 núcleos |
| `client_credentials` (assertion + DPoP + nonce) | 4 | 64 | 27.669 | 0 | 460,8 | 135,5 ms | 156,1 ms | 173,8 ms | 271,3 ms | 21,6 ms | 1,3 núcleos |
| `client_credentials` (assertion + DPoP + nonce) | 4 | 256 | 28.517 | 0 | 472,1 | 533,4 ms | 604,1 ms | 629,5 ms | 1082,7 ms | 88,3 ms | 1,3 núcleos |
| introspecção (assertion) | 4 | 8 | 70.891 | 0 | 1181,4 | 6,7 ms | 8,0 ms | 8,9 ms | 13,6 ms | 1,7 ms | 1,3 núcleos |
| introspecção (assertion) | 4 | 64 | 68.300 | 0 | 1137,3 | 54,3 ms | 65,0 ms | 76,7 ms | 124,1 ms | 26,3 ms | 1,3 núcleos |
| introspecção (assertion) | 4 | 256 | 69.374 | 0 | 1153,0 | 217,0 ms | 249,3 ms | 283,4 ms | 415,1 ms | 109,0 ms | 1,2 núcleos |
| leitura de gestão (DPoP + RFC 9421) | 4 | 8 | 24.371 | 0 | 406,1 | 19,5 ms | 22,0 ms | 24,1 ms | 41,5 ms | 1,4 ms | 1,4 núcleos |
| leitura de gestão (DPoP + RFC 9421) | 4 | 64 | 24.246 | 0 | 403,6 | 156,1 ms | 174,3 ms | 195,0 ms | 246,1 ms | 21,2 ms | 1,3 núcleos |
| leitura de gestão (DPoP + RFC 9421) | 4 | 256 | 24.328 | 0 | 404,5 | 624,6 ms | 687,0 ms | 697,6 ms | 713,6 ms | 88,9 ms | 1,3 núcleos |
| `client_credentials` (assertion + DPoP + nonce) | 12 | 8 | 40.003 | 0 | 666,6 | 11,8 ms | 13,6 ms | 15,1 ms | 42,0 ms | 0,0 ms | 2,1 núcleos |
| `client_credentials` (assertion + DPoP + nonce) | 12 | 64 | 50.081 | 0 | 834,1 | 73,3 ms | 91,3 ms | 136,7 ms | 269,3 ms | 10,3 ms | 2,6 núcleos |
| `client_credentials` (assertion + DPoP + nonce) | 12 | 256 | 52.906 | 0 | 880,6 | 286,3 ms | 320,2 ms | 362,7 ms | 591,6 ms | 46,0 ms | 2,5 núcleos |
| introspecção (assertion) | 12 | 8 | 103.311 | 0 | 1721,8 | 4,6 ms | 5,5 ms | 6,4 ms | 19,9 ms | 0,0 ms | 2,0 núcleos |
| introspecção (assertion) | 12 | 64 | 130.920 | 0 | 2181,2 | 28,8 ms | 33,0 ms | 38,2 ms | 91,2 ms | 11,9 ms | 2,6 núcleos |
| introspecção (assertion) | 12 | 256 | 134.096 | 0 | 2231,8 | 113,2 ms | 122,9 ms | 151,9 ms | 209,7 ms | 54,6 ms | 2,5 núcleos |
| leitura de gestão (DPoP + RFC 9421) | 12 | 8 | 34.898 | 0 | 581,5 | 13,5 ms | 16,0 ms | 18,7 ms | 45,6 ms | 0,0 ms | 2,1 núcleos |
| leitura de gestão (DPoP + RFC 9421) | 12 | 64 | 45.045 | 0 | 750,2 | 82,6 ms | 103,1 ms | 127,3 ms | 157,9 ms | 9,8 ms | 2,7 núcleos |
| leitura de gestão (DPoP + RFC 9421) | 12 | 256 | 45.075 | 0 | 750,4 | 322,4 ms | 433,8 ms | 465,0 ms | 534,9 ms | 46,4 ms | 2,6 núcleos |
| `client_credentials` (assertion + DPoP + nonce) | 24 | 8 | 40.099 | 0 | 668,2 | 11,8 ms | 13,6 ms | 15,9 ms | 68,0 ms | 0,0 ms | 2,0 núcleos |
| `client_credentials` (assertion + DPoP + nonce) | 24 | 64 | 76.172 | 0 | 1268,9 | 49,9 ms | 55,6 ms | 62,4 ms | 118,3 ms | 5,2 ms | 3,1 núcleos |
| `client_credentials` (assertion + DPoP + nonce) | 24 | 256 | 77.086 | 0 | 1282,6 | 197,1 ms | 212,3 ms | 246,8 ms | 406,2 ms | 30,0 ms | 3,1 núcleos |
| introspecção (assertion) | 24 | 8 | 102.412 | 0 | 1706,8 | 4,5 ms | 5,8 ms | 7,4 ms | 26,0 ms | 0,0 ms | 2,0 núcleos |
| introspecção (assertion) | 24 | 64 | 176.681 | 0 | 2944,1 | 21,2 ms | 26,7 ms | 31,3 ms | 61,0 ms | 6,8 ms | 3,1 núcleos |
| introspecção (assertion) | 24 | 256 | 178.851 | 0 | 2978,2 | 81,6 ms | 111,0 ms | 142,9 ms | 224,7 ms | 38,9 ms | 3,0 núcleos |
| leitura de gestão (DPoP + RFC 9421) | 24 | 8 | 36.985 | 0 | 616,3 | 12,9 ms | 14,2 ms | 15,2 ms | 39,3 ms | 0,0 ms | 2,0 núcleos |
| leitura de gestão (DPoP + RFC 9421) | 24 | 64 | 63.463 | 0 | 1057,1 | 59,1 ms | 71,0 ms | 87,2 ms | 164,1 ms | 5,3 ms | 3,1 núcleos |
| leitura de gestão (DPoP + RFC 9421) | 24 | 256 | 66.017 | 0 | 1097,6 | 228,3 ms | 262,8 ms | 311,0 ms | 381,6 ms | 30,1 ms | 3,1 núcleos |

**Leitura dos resultados.** Foram 1.818.682 requisições em 27 pontos de 60 s. **sem nenhuma falha**.

- **Sem deadlock.** Com 256 workers num pool de 4 conexões (64× o pool), toda requisição
  terminou. O máximo observado foi de 1,08 s, muito abaixo do prazo de 20 s. O código anterior
  falhava em 100 % das requisições a partir de concorrência igual ao pool.
- **Degradação gradual.** Acima da saturação, a vazão fica estável e só a latência cresce, de
  forma proporcional à fila. Por exemplo, a leitura de gestão com pool 4 ficou em 406 → 404 →
  405 req/s com p99 de 24 → 195 → 698 ms. A espera média por conexão explica o aumento.
- **O pool é o limitador principal.** Passar de 4 para 24 conexões aumentou a vazão saturada em
  cerca de 2,7× (`client_credentials` 472 → 1.283 req/s; leitura de gestão 405 → 1.098 req/s;
  introspecção 1.153 → 2.978 req/s). Com 24 conexões, o processo Go usa cerca de 3 núcleos, e o
  PostgreSQL e o gerador de carga dividem o restante da máquina.
- **Custo relativo.** A introspecção é a mais barata: uma assertion e uma linha de replay.
  `client_credentials` paga a assinatura do token e o nonce. A leitura de gestão verifica três
  vínculos (token, proof e assinatura) e grava duas linhas de replay.
- **Limites da medição.** É um limite inferior de uma instância nesta máquina (WSL2, 12 CPUs,
  PostgreSQL local), sem rede entre os componentes e sem o limitador. Não é capacidade de
  produção. Em produção, ajuste `pool_max_conns` e o número de instâncias, levando em conta o
  limitador por instância e o `max_connections` do PostgreSQL.

### 4.2 Topologia, carga sustentada

**Configuração.** A qualificação live do api-to-test rodou num container da rede `edge`:

- TLS verificado pela CA do Caddy;
- round robin entre `identra-1` e `identra-2`;
- 12 leituras de gestão assinadas por segundo, cerca de 6/s por instância, abaixo do limitador
  de 600/min;
- **12 min**, 16 workers.

Cada leitura usa um token DPoP, uma proof nova e uma assinatura RFC 9421 nova.

| Minuto | Requisições | Falhas | p50 | p95 | p99 | Máx. |
|---|---|---|---|---|---|---|
| 00 | 719 | 0 | 10,6 ms | 12,5 ms | 14,7 ms | 19,9 ms |
| 03 | 720 | 0 | 10,1 ms | 11,7 ms | 12,9 ms | 14,8 ms |
| 06 | 720 | 0 | 10,3 ms | 11,5 ms | 12,3 ms | 13,7 ms |
| 09 | 720 | 0 | 11,4 ms | 13,0 ms | 15,2 ms | 28,9 ms |
| 10 | 720 | 0 | 11,8 ms | 15,3 ms | 23,4 ms | 61,3 ms |
| 11 | 720 | 0 | 11,8 ms | 14,7 ms | 18,7 ms | 33,9 ms |
| **Total** | **8.639** | **0** | **10,6 ms** | **12,9 ms** | **15,3 ms** | **61,3 ms** |

Antes da carga sustentada, uma rajada de 64 leituras com 16 workers rodou sem falhas (677 req/s).

**Recursos** (amostras a cada 30 s):

- cada instância do Identra: 3–19 % de uma CPU e 14–19 MiB de memória;
- Caddy: cerca de 2 % de CPU e cerca de 21 MiB;
- PostgreSQL: 4–10 % de CPU e cerca de 125 MiB;
- conexões: 24–25, todas ociosas menos uma (dois pools de 12, o padrão do pgx com 12 CPUs).

**Limpeza do replay.** A tabela `replay_nonces` cresce cerca de 1.550 linhas por minuto (duas por
leitura: DPoP e assinatura). O janitor removeu as expiradas às 20:47–20:48 (1.442 e 864 linhas;
retenção de 5 min, ciclo de 15 min). O pico foi de cerca de 15 mil linhas e 5 MB, portanto a
tabela fica limitada. `dpop_nonces` ficou em 2–3 linhas.

O p99 subiu levemente nos minutos 9–11. Isso coincide com a medição de capacidade em processo,
que rodava em paralelo na mesma máquina, e não com degradação ao longo do tempo.

### 4.3 Números anteriores

A "saturação entre 44 e 45 workers" do registro anterior era o deadlock do P1, não um limite de
capacidade. Esses números foram invalidados em `security-evolution-status.md`.

## 5. Documentação atualizada

- **Novos:**
  - `docs/adr/0010-perfil-de-seguranca-de-clients.md` (contrato normativo de `private_key_jwt`,
    DPoP, nonce, RFC 9421, antirreplay e idempotência; substitui o arquivo de plano como norma);
  - `docs/adr/0011-proxy-reverso-e-tls-do-backend.md`;
  - `docs/INTEGRACAO-OIDC.md` (guia de integração de aplicações).
- **Atualizados:**
  - `ADR-0009` (contrato vigente e trechos históricos marcados);
  - `SECURITY.md` (perfil e checklist: proxy, TLS do backend, NTP, pool);
  - `CHANGELOG.md`;
  - `docs/OPERATIONS.md` §10 (contrato de proxy, TLS nativo, Caddy testado, notas de nginx,
    pool, prazo e relógio);
  - `README.md`;
  - `docs/TESTE-INTEGRACAO.md` §6 (topologia);
  - `docs/ARCHITECTURE.md` (regra de uma conexão por requisição);
  - `api/management-openapi.yaml` (idempotência, conflitos, `503`);
  - `docs/audits/security-evolution-status.md` (capacidade antiga invalidada).
- **api-to-test:** `README.md`, `.env.example`, `web/.env.example`, `Makefile`.

## 6. O que foi comprovado e o que depende da infraestrutura real

| Comprovado por teste neste ambiente | Depende da infraestrutura real |
|---|---|
| Ausência de deadlock com concorrência 8× o pool; degradação gradual sob saturação | Dimensionamento de `pool_max_conns` e `max_connections` para a carga e o hardware reais |
| Idempotência correta sob conflito e concorrência | — |
| TLS verificado cliente → proxy → backend com CA própria; recusa sem a CA | CA corporativa, emissão e rotação reais de certificados, HSTS e domínios reais |
| Contrato de proxy (Host, `X-Forwarded-*`, caminhos, cabeçalhos assinados, sem reenvio) com Caddy 2.11.4 | Outros proxies, balanceadores gerenciados e WAFs, que precisam ser validados contra o mesmo contrato (o nginx foi documentado, não testado) |
| Replay compartilhado entre 2 instâncias; failover sem reenvio | Isolamento real das redes e bloqueio de acesso direto aos backends |
| Fluxo completo em navegador real com DPoP, nonce e refresh | Navegadores e dispositivos dos usuários; armazenamento de chaves em mobile |
| Migrations up/down/up em banco limpo | HA, backup e restauração do PostgreSQL; migração sob carga |
| — | Sincronização de relógio (NTP, desvio < 5 s): só documentada |
| Carga sustentada de 12 min em 2 instâncias locais | Carga e padrão de tráfego de produção; limitador por instância versus número real de instâncias |

## 7. Riscos residuais

- **Proxies diferentes do Caddy testado:** exigem conferir o contrato. No nginx, o padrão reenvia
  `GET` após o round trip e não verifica o certificado do backend.
- **Limitador por instância:** o limite efetivo cresce com o número de instâncias.
- **Relógio:** um desvio acima de 5 s recusa assertions, proofs e assinaturas (fail-closed).
- **Tabelas `replay_nonces` e `dpop_nonces`:** crescem com o tráfego e dependem do janitor (a cada
  15 min).
- **Retenção em `idempotent_operations`:** cerca de 48 h, com atributos mascarados (risco aceito
  na auditoria).
- **Riscos já aceitos pelo plano:**
  - JWT de serviço não revogável individualmente (mitigado pela checagem viva);
  - revogação pública sem DPoP;
  - `htu` sem normalização de percent-encoding.

## 8. Maturidade e prontidão

| Dimensão | Antes | Agora |
|---|---|---|
| Desenho de segurança e aderência a RFCs | Alta | Alta (inalterada) |
| Correção de autenticação e autorização | Alta | Alta |
| Confiabilidade e disponibilidade | Insuficiente (P1) | **Boa**: sem deadlock, prazo por requisição, degradação gradual medida |
| Testes | Boa, com lacunas | **Boa**: concorrência acima do pool, conflitos, fuzz dos verificadores, topologia, navegador e capacidade |
| Documentação | Parcial | **Completa** para o perfil, o proxy e a integração |
| Prontidão para produção | Não pronto | **Apto a liberação controlada**, condicionada a validar o proxy e a CA da implantação real contra o contrato do runbook §10, dimensionar o pool e monitorar relógio, pool, `429` e `503` |
