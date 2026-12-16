# Auditoria técnica independente — Evolução de segurança do Identra

> **Baseline histórico (2026-12-13).** Este relatório registra o diagnóstico anterior às correções; para as correções e evidências subsequentes consulte [relatorio-correcoes-auditoria.md](relatorio-correcoes-auditoria.md), a auditoria de código de 2026-12-15 em [auditoria-bughunter-2026-12-15.md](auditoria-bughunter-2026-12-15.md) e os ADRs vigentes ([ADR-0010](../adr/0010-perfil-de-seguranca-de-clients.md), [ADR-0011](../adr/0011-proxy-reverso-e-tls-do-backend.md) e [ADR-0014](../adr/0014-rate-limiting-hibrido.md)).

- **Data:** 2026-12-13
- **Escopo:** branch `adds-increased-security` (HEAD `c3d17e3`, 30 commits sobre `main`), comparada ao plano `plano-evolucao-seguranca-identra.md` (arquivado e removido após consolidação nos ADRs) e ao registro [`security-evolution-status.md`](security-evolution-status.md). O resource server externo `api-to-test` (`000d291`) foi verificado apenas superficialmente.
- **Natureza:** somente auditoria. Nenhum código da aplicação foi alterado. Os testes complementares foram escritos em um arquivo temporário, executados contra um PostgreSQL 19 descartável (container próprio, porta 5499) e removidos em seguida.

---

## 1. Resumo executivo e diagnóstico geral

A evolução implementa o perfil de segurança previsto no plano com rigor técnico acima da média:

- `private_key_jwt` estrito em `/token`, `/introspect` e `/revoke`;
- DPoP obrigatório nos três grants, com `cnf.jkt` e `token_type=DPoP`;
- DPoP com `ath` em UserInfo e na gestão;
- HTTP Message Signatures (RFC 9421 e RFC 9530) em todas as rotas de gestão, inclusive leituras;
- antirreplay persistente com RLS;
- idempotência das criações;
- remoção completa dos client secrets;
- custódia de chaves restrita a administradores, com delegação explícita.

Os verificadores seguem a ordem correta: formato e limites, depois criptografia, depois replay. Eles rejeitam cabeçalhos perigosos (`jku`, `x5u`, `jwk`, `crit`) e membros JSON duplicados, e falham fechados quando a persistência fica indisponível. Não encontrei caminho de downgrade para Bearer ou Basic nem bypass de autenticação ou autorização.

Dois defeitos novos e comprovados, porém, impedem declarar a evolução pronta para produção:

1. **Deadlock do pool de conexões (alta).** A verificação de chave mantém uma transação aberta enquanto o antirreplay abre uma segunda conexão. Quando a concorrência atinge o tamanho do pool, **todas** as requisições autenticadas travam até o cancelamento. Isso afeta `/token` (clients confidenciais), `/introspect`, `/revoke` e toda a gestão. A "saturação entre 44 e 45 workers, com p95 de cerca de 10 s" registrada no relatório de status não é um limite de capacidade: é esse deadlock.
2. **Criação duplicada na gestão responde `503` em vez de `409` (média, regressão).** Um conflito de unicidade dentro da transação de idempotência aborta a transação. O registro posterior da resposta falha, e o cliente recebe "indisponível", o que induz a novas tentativas indefinidas.

Há ainda uma pendência de implantação relevante. O novo controle estrito de `Host` e `X-Forwarded-*` é correto e falha fechado. Mesmo assim, não há contrato de proxy documentado, e o `compose.prod.yml` não define `TRUSTED_PROXIES`. Com um proxy reverso típico, `/authorize`, `/token`, UserInfo e a gestão serão recusados. O teste com proxy TLS local não exercita essa situação.

**Diagnóstico:** o desenho e a lógica de segurança estão corretos e devem ser preservados. A implementação não está pronta para produção enquanto o item 1 não for corrigido, e os itens 2 e 3 deveriam ser resolvidos antes da liberação. As três correções são pequenas e localizadas. Nenhuma exige nova dependência ou mudança arquitetural.

---

## 2. Matriz de atendimento aos requisitos do plano

Legenda: ✅ atendido · ◐ parcial · ❌ não atendido · — fora do escopo deste ciclo, conforme o plano.

### 2.1 Private Key JWT (§4)

| Requisito | Status | Evidência |
|---|---|---|
| JWK pública P-256 cadastrada, rejeitando material privado, chave simétrica, curva errada, ponto inválido e `use`, `alg` ou `key_ops` incompatíveis | ✅ | `secjson.ParseStrictP256PublicJWK` (lista de campos permitidos e validação do ponto via `ecdh`); `crypto/client_jwk.go` |
| Sem `jku`, `x5u` ou certificados remotos | ✅ | `disallowedAssertionHeaders`, em `httpsec/client_assertion.go` |
| `client_assertion_type` correto, `client_id` coincidente, parâmetros únicos, Basic e `client_secret` recusados | ✅ | `authenticateBackchannelClient`; `ParseStrictOAuthForm` (duplicatas e múltiplos `Authorization`) |
| JWS compacto, `alg=ES256`, `typ=client-authentication+jwt`, `kid`, `iss=sub=client_id` | ✅ | `ClientAssertionVerifier.Verify` |
| `aud` único, igual ao issuer (string ou lista unitária) | ✅ | `parseExclusiveAudience` |
| `iat`, `exp` e `jti`; `0 < exp−iat ≤ 60 s`; tolerância de 5 s; `nbf` | ✅ | idem |
| Consumo atômico de `jti`, compartilhado entre `/token`, `/introspect` e `/revoke` | ✅ | `ReplayPurposeClientAssertion`, escopo `clientRefID` |
| Identidade autenticada sem permissões implícitas; conta de serviço e escopos ⊆ permissões | ✅ | `clientCredentialsHandler`, `serviceAccountScopes` |
| Emissor independente com `typ` obrigatório | ✅ (declarado) | `api-to-test` com teste live opt-in; não reexecutado nesta auditoria |

### 2.2 DPoP (§5)

| Requisito | Status | Evidência |
|---|---|---|
| `dpop_jkt` obrigatório junto com PKCE S256; persistido no pedido | ✅ | `Storage.CreateAuthRequest`; `auth_requests.dpop_jkt` |
| Comparação com a chave da proof antes de consumir o code | ✅ | `codeExchangeHandler`: o mismatch ocorre antes de `MarkCodeConsumed` e faz rollback |
| Proof com header único, `typ=dpop+jwt`, ES256, JWK P-256, `htm`, `htu` público, `iat`, `jti` | ✅ | `DPoPVerifier.Verify` |
| `cnf.jkt` nos JWTs de usuário e de serviço, token opaco vinculado e `token_type=DPoP` | ✅ | `tokens.go`, `service_account.go`, `issued_access_tokens.dpop_jkt` |
| ID token sem vínculo | ✅ | apenas `signAccessTokenJWT` recebe `cnf` |
| Refresh público preso à chave original; mismatch verificado **antes** da revogação por reuso | ✅ | `refreshExchangeHandler` |
| Refresh confidencial pode trocar a chave DPoP | ✅ | idem (somente `AuthMethodNone` exige a mesma chave) |
| `client_credentials` sem refresh | ✅ | `clientCredentialsHandler` |
| RS: `Authorization: DPoP` obrigatório, `ath`, rejeição de Bearer | ✅ | UserInfo (`userinfoHandler`) e gestão (`requirePermission`) |
| Introspecção devolve `cnf.jkt` e `token_type=DPoP`; `active:false` sem detalhes | ✅ | `SetIntrospectionFromToken` |
| Nonce de servidor no AS: emitido só após a assinatura válida, vinculado ao `jkt`, TTL de 60 s | ✅ | `DPoPVerifier.Verify` e `dpop_nonces` |
| Rejeição da reutilização de chaves cadastradas como chave DPoP (confidencial e gestão) | ✅ | `RejectRegisteredKeys` |

### 2.3 HTTP Message Signatures (§6)

| Requisito | Status | Evidência |
|---|---|---|
| Uma única assinatura com rótulo pareado; Structured Fields canônicos | ✅ | `singleMember` (round-trip canônico) |
| Componentes `@method`, `@scheme`, `@authority`, `@path`, `@query`, `authorization` e `dpop` | ✅ | `MessageSignatureVerifier.Verify` com verificação de cobertura em `httpsign` (`fields.contains`) |
| Corpo: `content-type` e `content-digest` (sha-256) cobertos e validados sobre os bytes recebidos | ✅ | `ValidateContentDigestHeader`; `Content-Encoding` recusado |
| Corpo inesperado recusado | ✅ | ramo `else if r.ContentLength != 0 …` |
| `keyid`, `alg`, `created`, `expires`, `nonce`, `tag=identra-management`; validade ≤ 60 s com tolerância de 5 s | ✅ | idem |
| Chave resolvida por realm, client do token e finalidade `http_signature` | ✅ | `WithActivePublicKey(..., tok.ClientID, KeyPurposeHTTPSignature, ...)` |
| Idempotência das criações: chave coberta pela assinatura, digest da requisição e efeito na mesma transação | ◐ | funciona no caminho feliz e com concorrência; **falha nos conflitos de negócio** (achado P2) |
| Erros estáveis, sem expor a base da assinatura | ✅ | `writeUnauthorized` |

### 2.4 Persistência, chaves e ciclo de vida (§7)

| Requisito | Status | Evidência |
|---|---|---|
| Tabela de chaves com FK composta, unicidade `(realm, client, finalidade, kid)` e thumbprint único no realm (impede reutilizar material e reciclar `kid`) | ✅ | migração `00014` |
| Tabelas de replay, nonces e idempotência com RLS `FORCE` e `WITH CHECK` | ✅ | `00014`; testes de RLS com o papel de runtime |
| `INSERT … ON CONFLICT DO NOTHING RETURNING`; conflito significa replay, erro significa indisponibilidade | ✅ | `SecurityStoreRepository.Consume` |
| Consumo isolado do rollback da operação de negócio | ✅, mas com efeito colateral | `WithinIndependentRealmTx`; a combinação com o lock da chave causa o achado **P1** |
| Revalidação da chave e do client na aceitação, com locks compatíveis com a revogação | ✅ | `FOR SHARE OF k, c` |
| Limpeza em lotes pelo janitor existente | ✅ | `maintenance_repository.go` |
| Custódia: apenas administradores; realm admin só com delegação concedida por um global; auditoria | ✅ | `RequireCredentialAuthority`; migração `00015`; eventos `client.key.*` |
| Retirada dos secrets do console, da API e do OpenAPI | ✅ | migração `00016`; `AuthorizeClientIDSecret` desativado; UI sem secrets |
| Corte de grants legados sem vínculo | ✅ | migração `00016` |

### 2.5 Implantação, discovery e contrato HTTP (§8)

| Requisito | Status | Evidência |
|---|---|---|
| Captura do alvo público antes de remover o prefixo do realm | ✅ | `ExtractPublicTarget` em `MultiRealmHandler.ServeHTTP` |
| Rejeição de alvos ambíguos (`//`, `..`, `%2f`, `%5c`, controles, fragmento) | ✅ | `ValidatePathSafety` (com fuzz) |
| Proxies autorizados por configuração; `X-Forwarded-*` de peers não confiáveis recusados | ✅ (código) / ◐ (operação) | o código está correto; o **contrato de proxy não está documentado**, e o `compose.prod.yml` não define `TRUSTED_PROXIES` (achado P3) |
| Discovery: `private_key_jwt`, `none`, ES256, `dpop_signing_alg_values_supported`, grants reais, sem Basic | ✅ | interceptor de discovery em `provider.go` |
| CORS com `DPoP` permitido e `DPoP-Nonce` e `WWW-Authenticate` expostos | ✅ | `cors.go` |
| OpenAPI de gestão e guias de integração | ◐ | o OpenAPI de gestão está completo; **faltam** guia para aplicações OIDC (`dpop_jkt`, desafio de nonce, `typ` e `aud` da assertion) e contrato de proxy; `SECURITY.md` e `CHANGELOG` estão desatualizados (achado P4) |

### 2.6 Testes e qualificação (§11–12)

| Requisito | Status | Observação |
|---|---|---|
| Vetores RFC 7638, 9421 e 9530; implementação cruzada | ✅ | `qualification_test.go` |
| Matriz DPoP e private_key_jwt | ✅ | testes de integração das fases 2 e 3 |
| Concorrência: uma única aceitação | ✅ | replay concorrente e duas instâncias |
| Indisponibilidade da persistência | ✅ | `failingReplayStore` |
| Carga e capacidade | ❌ | as medições registradas foram distorcidas pelo deadlock P1; precisam ser refeitas após a correção |
| Proxy real de implantação | ❌ | apenas proxy TLS local (ver §7) |
| `govulncheck`, `vet`, `race` e fuzz | ✅ | reexecutados nesta auditoria (§6) |

---

## 3. Avaliação das implementações complementares (não previstas no plano)

| Implementação | Avaliação |
|---|---|
| `WithinIndependentRealmTx` para o consumo de replay | Correta no objetivo: o rollback não reabre o replay. Combinada com `WithActivePublicKey`, porém, causa o deadlock P1. |
| Delegação explícita de custódia (`manage_client_credentials`, migração `00015`) | Adequada e proporcional. Fecha a autoelevação por administrador de realm, não concede autoridade automaticamente e é auditada. Preservar. |
| Revogação das chaves ao excluir um client | Correta. Obriga a exclusão a passar pela autoridade de custódia; uma conta de serviço não exclui um client com chaves. |
| `secjson` (rejeição de membros duplicados e JWK estrita) | Preservar. Fecha ambiguidades de parser entre implementações. |
| `reqmemo` (memorização por requisição no `/token`) | Correta: memoriza só resultados bem-sucedidos e dura apenas a requisição. |
| Limite e alfabeto do `Idempotency-Key` | Adequado. |
| Refatorações e simplificações paralelas (handlers → casos de uso, `httpapi`, desempenho do lookup de realm) | Sem regressão encontrada; a suíte completa passa. Ampliam o diff e dificultam a revisão, mas não são achados de segurança. |
| Remoção do `realmLookupAdapter` (o lookup passou a vir direto do repositório) | Verifiquei que o realm desativado continua recusado (`GetActiveBySlug`). |

---

## 4. Implementações corretas que devem ser preservadas

- A **ordem dos verificadores**: limites e parse estrito, depois criptografia, depois nonce e replay. O replay só é gravado após a validação criptográfica, e o desafio de nonce só é emitido após a proof ser validada.
- A **falha fechada**: indisponibilidade da persistência gera `503`, nunca aceitação; erro de alvo gera rejeição.
- A **separação de namespaces de replay** por finalidade (`client_assertion`, `dpop_as`, `dpop_userinfo`, `dpop_management`, `http_signature`) e as janelas de retenção maiores que as de aceitação (DPoP: `iat+95 s` contra `iat+65 s`; assertion e assinatura: `exp+35 s` contra `exp+5 s`).
- O **thumbprint único por realm**, que impede o mesmo material em duas finalidades ou em dois clients e a reciclagem de `kid`.
- No **refresh público**, a verificação da chave antes da revogação por reuso, o que impede um terceiro de revogar a família.
- Na **gestão**: o signatário fica vinculado ao `client_id` do token, a chave DPoP não pode ser uma chave cadastrada, as permissões são conferidas a cada chamada (token ∩ configuração atual) e uma conta de serviço não altera a si mesma nem outras contas de serviço.
- A adoção de `yaronf/httpsign@v0.7.0` **sem canonicalizador próprio**, com vetores e verificação cruzada.
- A **migração de corte** respeita o `NOBYPASSRLS` do migrator, percorrendo cada realm com o contexto de RLS.

---

## 5. Pendências, falhas e vulnerabilidades

### 5.1 Problemas comprovados

#### P1 — ALTA — Deadlock do pool de conexões na verificação de chaves (regressão de disponibilidade)

- **Onde:**
  - `internal/adapters/outbound/postgres/client_key_repository.go:141`: `WithActivePublicKey` abre uma transação, executa `SELECT … FOR SHARE` e chama o callback **com a transação aberta**.
  - Os callbacks chamam `Replay.Consume`, que usa `WithinIndependentRealmTx` e portanto pede **uma segunda conexão** ao pool:
    - `internal/adapters/inbound/httpsec/client_assertion.go:202-209`;
    - `internal/adapters/inbound/httpsec/message_signature.go:111-125`.
- **Mecanismo:** retenção com espera (*hold-and-wait*). Com N requisições concorrentes e um pool de N conexões, cada requisição segura uma conexão e espera outra, e nenhuma progride. O padrão do pgxpool é `max(4, NumCPU)` conexões, e nenhuma DSN do projeto define `pool_max_conns`.
- **Evidência:** teste complementar contra PostgreSQL 19, com o handler real e leituras de gestão assinadas, cada uma com prazo de 4 s.

  | Pool | Concorrência | Resultado |
  |---|---|---|
  | 2 | 2 | 2 × `200` em 18 ms |
  | 2 | 8 | **8 × `503` após 4,004 s** |
  | 4 | 4 | 4 × `200` em 29 ms |
  | 4 | 16 | **16 × `503` após 4,002 s** |

  Se fosse simples enfileiramento, a maior parte das requisições concluiria em milissegundos. A falha de 100 % no prazo caracteriza deadlock.
- **Impacto:**
  - O servidor não define prazo por requisição: `WriteTimeout` não cancela o contexto, e não há `TimeoutHandler`. Em produção, as requisições presas retêm conexões até o cliente desistir. Isso degrada **todas** as rotas que usam o banco, inclusive login e console.
  - Basta um pico de tráfego legítimo de clients confidenciais ou de M2M. Explorar a falha exige credenciais válidas, porque o segundo acquire só ocorre depois de uma assinatura válida, o que reduz o risco de DoS anônimo. O impacto sobre a disponibilidade continua alto.
  - Os números de "capacidade" do status (44 contra 45 workers) refletem esse defeito e não devem ser usados.
- **Correção proporcional:** fazer a inserção de replay **na mesma transação** da consulta da chave. Essa transação já é independente da transação de negócio: em `/token` e na gestão, a verificação ocorre antes de `tx.WithinRealm`. O consumo continua imune ao rollback do negócio e mantém o lock `FOR SHARE` contra a revogação concorrente, como pede o plano. Bastaria, por exemplo, que o callback recebesse uma variante do `ReplayStore` vinculada à transação corrente. Também convém:
  - um teste de integração com concorrência maior que o pool;
  - documentar `pool_max_conns` e um prazo por requisição (ou `TimeoutHandler`) nas rotas da API.

#### P2 — MÉDIA — Conflito na criação idempotente responde `503` em vez de `409` (regressão funcional)

- **Onde:** `internal/adapters/inbound/http/management/idempotency.go:117-146`.
- **Mecanismo:** o handler roda dentro da transação ligada ao contexto. Um *unique violation* (e-mail ou `client_id` duplicado) aborta a transação do PostgreSQL. O handler escreve `409`, mas o `Idempotency.Complete` seguinte falha com "current transaction is aborted", e a resposta vira `503 temporarily_unavailable`.
- **Evidência:** `POST /api/v1/users` com e-mail já existente e um novo `Idempotency-Key` retornou `503 "Idempotency persistence is unavailable"`. O mesmo caso de uso fora da transação de idempotência retorna `unique attribute value already exists`, que no `main` era mapeado para `409`. Para `POST /api/v1/clients` a conclusão é inferida do mesmo mecanismo (`client_repository.go:59`) e não foi executada.
- **Impacto:** clientes M2M tratam o `503` como erro transitório e repetem a chamada indefinidamente; o monitoramento registra uma falsa indisponibilidade. Não há perda de integridade, porque a transação inteira sofre rollback.
- **Correção proporcional:** persistir apenas respostas `2xx`. Para `≥ 400`, descartar a transação, como já acontece com `≥ 500`, e devolver a resposta. Respostas `4xx` não têm efeito a preservar, e o retry legítimo após um `201` continua recebendo o `201` armazenado. Uma alternativa é um savepoint em torno do handler. Falta um teste para esse caso.

### 5.2 Riscos potenciais e pendências

#### P3 — MÉDIA (implantação) — Contrato de proxy ausente para o novo controle estrito de `Host` e `X-Forwarded-*`

- **Fato:** `ExtractPublicTarget` (`httpsec/target.go:136-143`) recusa `X-Forwarded-*` vindos de peer fora de `TRUSTED_PROXIES` e exige `Host` (ou `X-Forwarded-Host` vindo de proxy confiável) igual à autoridade de `PUBLIC_BASE_URL`. Esse erro bloqueia `/authorize` (`provider.go:182`), os três grants, UserInfo e a gestão. No `main`, o issuer derivava apenas da configuração e não dependia de `Host`.
- **Risco:** o `compose.prod.yml` publica a aplicação em `127.0.0.1:8080` para um proxy no host, mas não define `TRUSTED_PROXIES`. Em geral, o peer visto pelo container é o gateway da rede Docker, não `127.0.0.1`. O `proxy_set_header Host $proxy_host` padrão do nginx também não preserva a autoridade pública. A implantação típica falharia **fechada**: é seguro, mas interrompe login e emissão. Não há documentação de quais cabeçalhos preservar, de `TRUSTED_PROXIES` e da proibição de normalizar caminho e cabeçalhos.
- **Ação:** documentar o contrato de proxy em `OPERATIONS.md`, cobrindo:
  - preservar `Host` ou enviar `X-Forwarded-Host` e `X-Forwarded-Proto`;
  - definir `TRUSTED_PROXIES` com o CIDR real;
  - não mesclar nem reformatar `Signature`, `Signature-Input`, `DPoP` e `Content-Digest`;
  - não normalizar caminho nem escapes;
  - não comprimir o corpo de requisições;
  - não fazer retry automático de POST.

  Também convém incluir `TRUSTED_PROXIES` no `compose.prod.yml` e um teste com o proxy de implantação real.

#### P4 — BAIXA — Documentação inconsistente com o comportamento

- `SECURITY.md:37` e `:49` ainda descrevem `client_secret_basic` e "rotate secrets with a grace period".
- O `CHANGELOG.md` não registra a evolução (DPoP, private_key_jwt, HTTP Signatures, remoção de secrets, migrações `00014`–`00016`), e a linha 10 ainda anuncia `client_secret_basic`.
- O `ADR-0009` remete ao arquivo de plano na raiz como "perfil vigente". Um plano não é um registro de decisão estável; falta um ADR curto para o perfil adotado.
- Não há guia de integração para **aplicações OIDC**: `dpop_jkt` obrigatório no `/authorize`, desafio `use_dpop_nonce` no `/token`, requisitos de `typ` e `aud` da assertion para SDKs de terceiros e `token_type=DPoP`. Esses pontos aparecem apenas no OpenAPI de gestão e no registro de status.

#### P5 — BAIXA — Lacunas de teste

- Não há teste de concorrência acima do tamanho do pool; ele teria revelado o P1.
- Não há teste de conflito de negócio dentro da idempotência; ele teria revelado o P2.
- Os fuzz targets cobrem `singleMember`, `ValidatePathSafety`, `normalizeAuthority` e o JSON estrito, mas não os verificadores completos (`DPoPVerifier.Verify`, `ClientAssertionVerifier.Verify`). Esses verificadores têm boa cobertura de unidade e de integração, então o ganho seria marginal.

#### Riscos residuais aceitos pelo plano (sem ação obrigatória)

- O nonce obrigatório no `/token` gera duas idas por emissão e uma linha em `dpop_nonces` para cada desafio. A tabela fica limitada pelo rate limit por IP e pela limpeza, o que é aceitável.
- A comparação de `htu` normaliza esquema, host e porta padrão, mas não o *case* de percent-encoding. O risco de interoperabilidade é baixo, porque o Identra não emite caminhos com escapes.
- A revogação por client público não exige DPoP (RFC 7009); revogar não concede acesso.
- O JWT de serviço não é revogável individualmente; a checagem de permissões a cada chamada mitiga o risco.
- `idempotent_operations` guarda o corpo da resposta (atributos mascarados) por até ~48 h: 24 h de validade mais 24 h de retenção do janitor. Não há credenciais. Opcionalmente, a limpeza pode usar `expires_at < now()`.

### 5.3 Vulnerabilidades de segurança

Não encontrei vulnerabilidade que permita bypass de autenticação, downgrade para Bearer ou Basic, troca de realm, confusão de tokens ou elevação de privilégio. O P1 é uma falha de **disponibilidade** com impacto de segurança operacional e exige credenciais válidas.

---

## 6. Oportunidades de melhoria (por prioridade)

| Prioridade | Melhoria | Justificativa |
|---|---|---|
| **P0 (bloqueia a liberação)** | Corrigir o P1 (replay na mesma transação da consulta da chave) e adicionar um teste com concorrência maior que o pool | Disponibilidade de todo o serviço |
| **P1** | Corrigir o P2 (não persistir respostas `≥ 400`) e adicionar teste | Semântica de erro correta para M2M |
| **P1** | Contrato de proxy, `TRUSTED_PROXIES` no `compose.prod.yml` e teste com o proxy real (P3) | Sem isso, a implantação típica falha |
| **P1** | Definir `pool_max_conns` e um prazo por requisição para as rotas da API | Limita o efeito de qualquer contenção futura |
| **P2** | Atualizar `SECURITY.md`, `CHANGELOG`, ADR e o guia de integração OIDC (P4) | Consistência entre documentação e comportamento |
| **P2** | Refazer a qualificação de carga após o P0, com baseline e métricas de pool, CPU e WAL | Os números atuais estão contaminados pelo P1 |

Não recomendo novas dependências, Redis, cache de chaves ou mudanças arquiteturais. As correções cabem nos componentes existentes.

---

## 7. Avaliação do cenário "proxy TLS local"

**O que o teste com proxy TLS local efetivamente comprovou:**

- `htu` e `@authority` são calculados a partir da origem pública, inclusive com `X-Forwarded-Host` e `X-Forwarded-Proto` enviados por um proxy confiável;
- `X-Forwarded-*` forjados pelo cliente não alteram o issuer;
- o replay de uma mesma requisição entre duas instâncias com o mesmo PostgreSQL é aceito uma única vez;
- os fluxos de navegador (login, refresh, UserInfo e API Go) funcionam sobre HTTPS.

**O que ele não garante:**

1. **Topologia real.** O peer real e o CIDR em `TRUSTED_PROXIES` (rede Docker, LB ou ingress) não foram exercitados; veja o P3.
2. **Comportamento de proxies de produção:**
   - nginx, Envoy, ALB, CDNs e WAFs podem normalizar caminhos (`merge_slashes`, decodificação de `%2F`);
   - podem mesclar ou reformatar cabeçalhos estruturados. O Identra exige uma única linha canônica em `Signature`, `Signature-Input` e `Content-Digest`;
   - podem remover cabeçalhos desconhecidos (`DPoP`, `Signature`);
   - podem alterar `Host`, converter HTTP/2 em HTTP/1.1, aplicar limites de tamanho de cabeçalho ou comprimir corpos;
   - podem fazer **retry automático de POST**: a nova tentativa é recusada como replay, embora a primeira possa ter sido efetivada.
3. **PKI.** O navegador ignorou a CA autoassinada no perfil temporário. A validação de cadeia, a configuração TLS e o HSTS não foram exercitados.
4. **Proteção do trecho proxy → backend**, premissa do plano para dispensar assinatura no `/token`. Esse trecho não foi exercitado; o `compose.prod.yml` usa HTTP interno em loopback.
5. **Carga e concorrência realistas.** O cenário local não distinguiu deadlock de saturação (P1).
6. **Relógio entre instâncias** (NTP): as janelas de 60 s mais 5 s dependem dele.

**A validar em ambiente representativo:** o proxy definitivo com a configuração de produção; os testes de host forjado, escapes, query repetida e cabeçalhos estruturados através do proxy; ausência de retry automático de POST; TLS interno ou rede isolada; carga sustentada após a correção do P1; e alarmes de desvio de relógio.

---

## 8. Evidências, testes realizados e limitações

**Executado nesta auditoria:**

| Verificação | Resultado |
|---|---|
| `go build ./...`, `go vet ./...` | OK |
| `go test -count=1 -race ./...` (unidade e E2E) | todos os pacotes passaram |
| Integração PostgreSQL 19 descartável, `-race` (`tests/integration`) | todos passaram, sem testes pulados |
| Teste complementar de duplicidade na idempotência | **falha comprovada (P2)** |
| Teste complementar de concorrência com pool 2 e 4 | **deadlock comprovado (P1)** |
| Fuzz de 15 s em cada um dos 5 targets de `httpsec` e `secjson` | sem falhas |
| `govulncheck ./...` e `-mode=binary` com a toolchain fixada `go1.27.5` | nenhuma vulnerabilidade |
| `go mod verify` | todos os módulos verificados |
| `api-to-test`: `go test ./...` | OK |
| Inspeção de `yaronf/httpsign@v0.7.0`: verificação de cobertura dos componentes e restauração do corpo após o digest | comportamento adequado ao uso |

**Observação sobre a toolchain:** a toolchain local (`go1.27.3`) acusa 7 vulnerabilidades da biblioteca padrão que já estão corrigidas na versão `1.27.5` fixada no `Dockerfile` e no CI. O status registra execuções com `GOTOOLCHAIN=local`. As varreduras devem sempre usar a toolchain fixada.

**Limitações desta auditoria:**

- Não executei os testes de navegador, os testes live do `api-to-test`, os testes com duas instâncias através de proxy nem a carga sustentada.
- A análise do `api-to-test` foi superficial.
- O caso `POST /clients` do P2 foi inferido do mesmo mecanismo, não executado.
- Não consultei o Context7. A análise da biblioteca `httpsign` usou o código-fonte instalado da versão exata, e os demais pontos usaram as RFCs citadas no próprio plano.

---

## 9. Maturidade, segurança e prontidão para produção

| Dimensão | Avaliação |
|---|---|
| Desenho de segurança e aderência a RFCs 7523, 10070, 9449, 9421, 9530 e 7638 e ao BCP 9700 | **Alta.** Perfil estrito e coerente, sem atalhos de compatibilidade inseguros. |
| Correção da lógica de autenticação e autorização | **Alta.** Nenhum bypass ou downgrade encontrado. |
| Confiabilidade e disponibilidade | **Insuficiente** até corrigir o P1. |
| Testes | **Boa** cobertura funcional e de segurança; **lacunas** de concorrência sob limite de recursos e de conflitos de negócio. |
| Documentação | **Parcial** (P3, P4). |
| Prontidão para produção | **Não pronto.** Bloqueador: P1. Recomendados antes da liberação: P2, P3 e nova qualificação de carga e de proxy real. Depois disso, o Identra estará apto a uma liberação controlada com o perfil de segurança pretendido. |
