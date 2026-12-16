# Evolução da Segurança do Identra — Registro de Implementação

> **Registro histórico (2026-12-13).** Este acompanhamento documenta a execução do ciclo de evolução de segurança de dezembro de 2026. Os contratos normativos vigentes estão consolidados nos ADRs ([ADR-0010](../adr/0010-perfil-de-seguranca-de-clients.md), [ADR-0011](../adr/0011-proxy-reverso-e-tls-do-backend.md) e [ADR-0014](../adr/0014-rate-limiting-hibrido.md)) e a auditoria posterior está em [auditoria-bughunter-2026-12-15.md](auditoria-bughunter-2026-12-15.md).

Este documento registra o progresso, as decisões técnicas, os arquivos alterados, os testes executados e as pendências da implementação definida originalmente em `plano-evolucao-seguranca-identra.md` (plano arquivado e removido após consolidação nos ADRs).

> **Atualização de 2026-12-13 (correções da auditoria independente).** Os números de capacidade das linhas 47–50 abaixo estão **invalidados**. A "saturação entre 44 e 45 workers" era o deadlock do pool PostgreSQL: a busca da chave segurava uma conexão enquanto o replay pedia outra. Não era limite de capacidade. O defeito foi corrigido (ADR-0010 §6). A nova medição, com o teste opt-in `TestPostgreSQL19Capacity`, a topologia Caddy com duas instâncias e carga sustentada, está em [relatorio-correcoes-auditoria.md](relatorio-correcoes-auditoria.md).

## Progresso das Fases

| Fase | Estado | Resumo |
|---|---|---|
| 0. Contratos e qualificação | Concluída | Reexecutada a suíte upstream de `httpsign@v0.7.0`; RFCs 9421, 9449 e 9530 e a documentação oficial do `oidc-client-ts@3.5.0` foram consultadas. O Context7 MCP não estava disponível nesta sessão; `govulncheck` e auditorias npm finais passaram. |
| 1. Persistência e chaves | Concluída | Migrations 00014–00016, P-256/RFC 7638, repositórios com RLS, replay e idempotência; delegação explícita sem concessão automática. Listagem de chaves agora também valida autoridade no caso de uso e audita sucesso; tentativas negadas recebem `RealmID` para persistência correta da auditoria. A autorização global/delegada e auditoria passaram na suíte PG19 atual (45/45). |
| 2. Autenticação assimétrica | Implementada | Private Key JWT (ES256, `typ`, `kid`, audiência exclusiva, validade curta e replay compartilhado) em `/token`, `/introspect` e `/revoke`; Basic e `client_secret` são recusados. Testes anteriores cobrem fluxos e falha fechada de persistência; suíte integrada atual aprovada. |
| 3. DPoP no AS e nos três RS | Concluída e integrada | Chrome isolado realizou login e refresh; UserInfo aceitou proofs DPoP com access token JWT e opaco. A SPA acessou a API Go por DPoP com ambos os formatos, incluindo introspecção autenticada do token opaco. |
| 4. HTTP Signatures e M2M | Concluída e integrada | Leitura e escrita reais passaram com clients e chaves distintos; a repetição idempotente não duplicou a fixture, e o client write-only foi recusado na leitura. Chamadas assinadas passaram através de TLS proxy para Identra/PostgreSQL reais. |
| 5. Corte integrado | Concluída no ambiente descartável | Discovery, CORS, OpenAPI, GUI, exemplos e runbooks estão alinhados; a execução no navegador/API comprovou os fluxos sem downgrade. O `api-to-test` inclui um teste live opt-in documentado para repetir a qualificação em outro realm descartável. |
| 6. Qualificação operacional | Concluída em 2026-12-13, com liberação controlada | A qualificação original (linhas abaixo) foi invalidada pelo deadlock do pool (P1 da auditoria independente). Refeita após as correções: topologia Caddy 2.11.4 com duas instâncias e TLS verificado nos dois saltos; replay entre instâncias recusado; failover; navegador real; capacidade em processo (1,82 milhão de requisições, 0 falhas); carga sustentada de 12 min na topologia (0 falhas, p99 15,3 ms). Pendentes de infraestrutura real: proxy e CA da implantação, NTP, HA do PostgreSQL. Ver [relatorio-correcoes-auditoria.md](relatorio-correcoes-auditoria.md). |

## Baseline Inicial

- **Identra (`6cadf34`)**:
  - `GOTOOLCHAIN=local go test -count=1 -race ./...`: todos os pacotes passaram.
  - `make test-integration` (PostgreSQL 19 em Docker): 31/31 passaram, 0 pulados.
  - `govulncheck ./...`: nenhuma vulnerabilidade encontrada.
- **api-to-test (`4ca9c6a`)**:
  - `go test -count=1 -race ./...`: todos os pacotes passaram.
  - `govulncheck ./...`: nenhuma vulnerabilidade encontrada.

## Decisões Técnicas da Fase 0

1. **Biblioteca HTTP Message Signatures (`github.com/yaronf/httpsign@v0.7.0`)**:
   - Aprovada após verificação do `go.mod`, execução integral da suíte upstream (`ok github.com/yaronf/httpsign 0.410s`), varredura `govulncheck` (0 vulnerabilidades na biblioteca e transitivas; CVE-2026-73859 já corrigida desde v0.5.2), e testes com vetores RFC 9421 + RFC 9530 (`@method`, `@scheme`, `@authority`, `@path`, `@query` vazio e repetido, `Content-Digest: sha-256=:...:`, assinatura raw ECDSA P-256 IEEE P1363 verificada por implementação independente).
   - `github.com/common-fate/httpsig@v0.2.1` foi testada em paralelo: assina em formato compatível quando os mesmos componentes são usados (validado com `yaronf/httpsign` verificando assinaturas geradas por `common-fate/httpsig`), porém **não** suporta `@path` ou `@query` e reordena os parâmetros de `@signature-params` na verificação, tornando-a inadequada como verificador principal do perfil de gestão.
2. **Contratos congelados**:
   - `private_key_jwt`: `alg=ES256`, `typ=client-authentication+jwt`, `kid` obrigatório, `iss=sub=client_id`, `aud` único igual ao `issuer` do realm, `0 < exp-iat <= 60s`, tolerância de 5s, consumo atômico de `jti` compartilhado por `/token`, `/introspect` e `/revoke`.
   - `DPoP`: `typ=dpop+jwt`, `alg=ES256`, JWK P-256 pública embutida, `htm`, `htu` público sem query/fragmento, `iat` até 60s + 5s skew, `ath` em RS, desafio `use_dpop_nonce` no `/token`, `token_type=DPoP`, `cnf.jkt`.
   - `HTTP Message Signatures` (gestão): `alg="ecdsa-p256-sha256"`, `tag="identra-management"`, `keyid`, `created`, `expires` (`0 < expires-created <= 60s`, skew 5s), `nonce`, componentes comuns `@method`, `@scheme`, `@authority`, `@path`, `@query`, `authorization`, `dpop`, mais `content-type` e `content-digest` (`sha-256`) em rotas com corpo e `idempotency-key` em criações não idempotentes.

## Continuidade e evidências finais desta retomada

- Revisão do código confirmou que as fases 2–4 estavam mais avançadas do que indicava o registro anterior. A decisão aprovada para custódia está implementada: administradores globais gerenciam credenciais em qualquer realm; administradores de realm só com delegação explícita concedida/revogada por global; sem backfill automático; contas de serviço não recebem autoridade. Leituras, cadastros, revogações e delegações validam a permissão no backend.
- Corrigida a auditoria de leituras negadas: o evento administrativo agora inclui o realm da rota, necessário para persistir sob isolamento por realm. O teste PostgreSQL confirma uma listagem autorizada e uma tentativa negada registradas.
- `api-to-test/internal/adapters/auth/dpop.go` passou a rejeitar membros JSON duplicados, parâmetros JWK fora do perfil e `key_ops`/`use`/`alg` incompatíveis. A introspecção de token opaco não aceita resposta ativa sem `exp`.
- `api-to-test/internal/adapters/identra` agora permite criação de fixture somente com um `ManagementClient` explicitamente configurado para `identra:users:write`; esse fluxo assina `Content-Type`, digest RFC 9530 e chave de idempotência, enquanto o bootstrap principal continua read-only.
- O middleware de idempotência do Identra limita a chave a 128 bytes visíveis ASCII e exige exatamente um valor, evitando armazenamento sem limite de identificador.
- O `api-to-test/internal/adapters/identra/live_qualification_test.go` é opt-in e cria fixtures somente em realm descartável. Testou Private Key JWT, DPoP, HTTP Message Signatures/RFC 9530, idempotência, isolamento read/write e replay simultâneo entre duas instâncias. `README.md` documenta as variáveis e o limite de carga.
- E2E no Chrome isolado: login e consentimento, refresh JWT e depois opaco, chamada UserInfo com DPoP para ambos os formatos, cadastro/listagem no API Go com DPoP e leitura de perfil pelo service account read-only. O Chrome ignorou a CA autoassinada somente no perfil temporário; a aplicação e o proxy continuaram em HTTPS.
- Duas instâncias Identra usaram o mesmo PostgreSQL 19 descartável atrás de um TLS reverse proxy local com host/proto encaminhados. A mesma requisição DPoP+Signature foi encaminhada à segunda instância e recebeu 401 depois da primeira aceitação. Headers `X-Forwarded-*` forjados pelo cliente não alteraram o issuer anunciado.
- Carga de qualificação em `-race`: 512 leituras M2M concorrentes, 8 workers, 2 instâncias, PostgreSQL 19 e proxy TLS: **416,7 req/s**, p50 **18,9 ms**, p95 **21,1 ms**, p99 **22,3 ms**; a leitura posterior ao pico passou. É uma amostra local, sem baseline comparável, teste sustentado ou medição de CPU/WAL/bloat, portanto não define SLO nem limite de capacidade.
- Rampa adicional sem `-race`, após separar os contextos de setup, carga e recuperação no harness: 1.000 leituras/32 workers passaram (**689,6 req/s**, p50 **50,7 ms**, p95 **67,2 ms**, p99 **71,8 ms**); 512/40 passaram (**669,7 req/s**, p50 **70,4 ms**, p95 **91,2 ms**, p99 **99,1 ms**); 512/44 passaram (**699,3 req/s**, p50 **57,2 ms**, p95 **106,0 ms**, p99 **109,5 ms**). Com 512/45, 357 chamadas falharam; com 512/46, 365 falharam; com 512/48, 508 falharam; com 512/64, 503 falharam. O p95 desses testes foi aproximadamente **10,0 s**, e as leituras de recuperação passaram. A observação delimita saturação nesta máquina entre 44 e 45 workers, mas não é capacidade publicável: foram rajadas curtas, sem baseline equivalente ou coleta de CPU/WAL/pool/bloat.
- A execução anterior de 1.000/128 também teve timeouts, mas usava o mesmo deadline de 20 s para setup, carga e recuperação e seguiu uma carga de 512 leituras; não separava recuperação do esgotamento do contexto e pode ter atingido limites por IP/realm. Não é evidência válida para estimar capacidade. O harness foi corrigido e a faixa foi medida novamente com testes menores e janelas limpas.
- A execução anterior de 1.000/64 falhou com 897 erros e recuperação 429 porque execuções próximas já haviam consumido o limite deslizante por IP/realm. Não usar essa amostra para inferir capacidade. O harness agora agrega falhas e usa timeout independente para verificar recuperação; o README orienta aguardar a janela do limitador entre execuções.
- Verificações finais: `go test -count=1 -race ./...` e `go vet ./...` nos dois módulos; integração PostgreSQL 19 isolada com `-race`; nove fuzz targets específicos executados por 5 s; suíte upstream `httpsign`; `govulncheck ./...` e varredura dos dois binários; `go mod verify`; check/build Svelte e build/lint React; `npm audit --audit-level=moderate` nos dois frontends. Todos passaram sem falhas ou vulnerabilidades conhecidas.
- Ainda pendentes para liberação de produção: teste com o proxy/CA e topologia reais de implantação, carga sustentada com baseline, métricas de CPU/alocações/pool/WAL/índices/limpeza e confirmação do ponto de saturação em janela limpa. Não declarar o aceite operacional integral nem publicar capacidade de produção até obter essas evidências.

As alterações locais preexistentes foram preservadas. Nenhum commit, push, reset ou alteração de histórico foi realizado.
