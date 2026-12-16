# Identra — Progresso do hardening

> **Registro histórico.** Este acompanhamento descreve o hardening a partir do commit `8552aaf` e não reflete o estado atual. O perfil vigente está no [ADR-0010](../adr/0010-perfil-de-seguranca-de-clients.md), no [ADR-0011](../adr/0011-proxy-reverso-e-tls-do-backend.md) e no [ADR-0014](../adr/0014-rate-limiting-hibrido.md); as últimas correções e auditorias estão em [relatorio-correcoes-auditoria.md](relatorio-correcoes-auditoria.md) e [auditoria-bughunter-2026-12-15.md](auditoria-bughunter-2026-12-15.md).

Base de comparação é o commit `8552aaf`. O [relatório de auditoria](technical-security-audit.md) permanece como referência dos achados. A implementação está em andamento e ainda tem bloqueadores de produção.

| Achado | Alteração nesta etapa | Evidência ou trabalho restante |
|---|---|---|
| A01 | Contenção parcial. Realms `required` recusam login, cadastro e grants de fator único. | Falta implementar enrollment, desafios, verificação dos fatores e obrigatoriedade administrativa. Realms que exigem MFA ficam indisponíveis para autenticação de fator único até a entrega do fluxo. |
| A02 | Refresh com família persistida, trava por família, validação do client e dos vínculos, revogação e auditoria com commit antes de `invalid_grant`. | Regressão concorrente em PostgreSQL 19 verificou família, access tokens e evento após a resposta. Faltam os ensaios ampliados de falhas e múltiplas instâncias. |
| A03 | O code exchange mantém o vínculo de sessão. O refresh e os endpoints online exigem sessão ativa do mesmo usuário e realm. Consentimento explícito e finalização do pedido compartilham transação. | Testes verificaram efeitos persistidos da emissão, unicidade da conclusão e consentimento. Faltam o cutover integral de sessões legadas, a matriz de desativação e o ensaio com consumidores JWT locais. |
| A04 | Em aberto. | A CLI atual ainda não cobre todas as dependências da Master Key. |
| A05 | Compose de produção usa provisionamento próprio com passwords independentes em secrets. | O script inicializou PostgreSQL 19 limpo, e as migrations e a suíte real autenticaram como as roles separadas. Falta o ensaio completo de implantação Compose e rotação de credenciais de um volume existente. |
| A06 | Adaptador transacional usa APIs públicas da ZITADEL OIDC. Código é consumido após validação, e resposta só é entregue após commit. | Em banco real, perda da chave de assinatura deixou o código resgatável. Após restaurar a chave, duas requisições concorrentes produziram apenas um grant. |
| A07 | Introspecção autorizada só ao client emissor ou a um client confidencial presente no `aud` do token; os demais recebem `active:false`. | Integração em PostgreSQL 19 com emissor, API na audiência e client sem relação. Falta um cadastro dedicado de resource servers (hoje a API é um client confidencial). |
| A08 | Publicação valida os perfis e utiliza lock por realm com rechecagem de versão. Lookup rejeita correspondências ambíguas e vincula valor normalizado à definição. | PostgreSQL 19 rejeitou ambiguidade e publicação incompatível, preservando o schema anterior. Faltam ensaios concorrentes com publicação interrompida e o procedimento de transformação explícita de dados. |
| A09 | Removidos grants implícitos de runtime sobre Goose. FKs compostas protegem as novas famílias. | Verificado em banco real com grants de uma base antiga e instalação limpa. Faltam as demais FKs do plano, autorização do outbox e a matriz completa de isolamento. |
| A10 | Recuperação pública por e-mail (SMTP global) com resposta anti-enumeração, token de uso único e redefinição atômica (token, senha, sessões, tokens e auditoria). Worker do outbox reserva jobs por lease de 2 minutos com `FOR UPDATE SKIP LOCKED`. | Testes de serviço, de páginas e de integração em PostgreSQL 19 cobrem uso único, revogação e isolamento por realm. Faltam verificação de e-mail e MFA na recuperação. |
| A11 | Discovery lista apenas code e refresh, e o endpoint de token restringe métodos e grants. | Teste de contrato valida os metadados principais. Faltam o perfil RFC 9068 completo e testes oficiais. |
| A12 | Hostname administrativo HTTPS separado em produção, com roteamento validado pelo `Host`. | Teste de roteamento cobre origens cruzadas e cabeçalho encaminhado. O smoke da imagem confirmou readiness, SPA e recusa de rotas nos hosts errados. Falta navegador real. |
| A13 | Unicidade de chave ativa e janela de `verify_only` aplicada a JWKS. | Rotações simultâneas e expiração de publicação testadas em PostgreSQL 19. Faltam janela mínima ligada ao contrato dos RPs e revogação online por `kid`. |
| A14 | Endpoint de tokens envia `no-store` e `no-cache`. CORS dos endpoints de protocolo aceita só origens em `allowed_origins` de clients ativos do realm, sem credenciais; discovery e JWKS continuam abertos. | Teste de preflight com origem cadastrada, não cadastrada e metadados públicos; integração do lookup em PostgreSQL 19. Faltam limites compartilhados entre instâncias e cache uniforme da API administrativa. |
| A15 | Rehash e criação de sessão conferem o hash que foi verificado. Troca de senha, revogação das outras sessões e auditoria confirmam juntas. | Falha de auditoria manteve a senha anterior e as sessões em banco real. Faltam testes de concorrência para todos os writers e renovação da sessão corrente. |
| A16 | `/logout` encerra apenas a sessão do `sid` do `id_token_hint` ou do cookie e revoga, na mesma transação, os tokens de todos os clients dessa sessão. "Encerrar todas" é explícito (conta e API administrativa). `sid` incluído no ID token. Refresh renova a inatividade e não ultrapassa a sessão. | Integração em PostgreSQL 19 cobre sessão única, cookie, isolamento entre realms, token opaco e refresh após inatividade. Falta entrega durável do Back-Channel Logout. |
| A17 | Bootstrap e proteção do último administrador compartilham lock de instância. | Teste concorrente do bootstrap confirmou um vencedor e um evento. Faltam a autorização de enrollment administrativo e teste concorrente de desativação. |
| A18 | Janitor de retenção a cada 15 minutos, em lotes de 1000 por transação, para auth requests, access e refresh tokens, famílias sem tokens, sessões, action tokens, sessões administrativas e jobs concluídos do outbox (migration `00013`). ADR-0006 atualizado. | Integração em PostgreSQL 19 semeia linhas vivas e mortas e confirma que só as mortas somem e que o refresh vivo continua funcionando. Faltam medições em volume. |
| A19 | Contexto Docker reduzido por allowlist, bases fixadas por digest e SPA compilada em estágio próprio. | Build local aprovado. Faltam evidência de reprodutibilidade e ensaio Compose. |
| A20 | Em aberto. | Faltam atualização dos ADRs e documentação de operação e ameaça consolidadas. |
| A21 | Go 1.27.4 fixado no builder e na CI, com gate de advisories em fonte e binário. | `govulncheck` aprovado na fonte e no binário extraído da imagem. O artefato confirmou Go 1.27.4, `CGO_ENABLED=0` e link estático. |
| A22 | UserInfo, ID e access tokens filtram atributos sensíveis pela definição publicada. Mapeamentos de claims são validados na API e a publicação do schema recusa quebrar referências (ADR-0008). | Faltam cifra dos originais, aplicação uniforme de visibilidade nas interfaces e verificação de e-mail. |

## Revisão de 2026-12-10

Auditoria complementar encontrou e corrigiu, cada item com teste de regressão que falhava antes:

| Achado | Correção |
|---|---|
| Tentativas de TOTP e de código de recuperação sem limite (cookie de desafio de 10 min) | Limite de 5 tentativas a cada 5 min por usuário; ao estourar, o desafio é descartado e exige novo login. |
| `POST /account/mfa/enroll` sobrescrevia e desligava o TOTP ativo sem senha | Segredo novo fica pendente (migration `00011`); o ativo vale até a confirmação; trocar de dispositivo exige a senha atual. |
| Login administrativo sem limite de tentativas | Limite por IP (20/5 min) e por e-mail (10/5 min), resposta `429 rate_limited`. |
| ID token aceito como access token; JWT sem `scope` | Perfil RFC 9068: `typ: at+jwt`, `scope`, ID token com `aud = [client_id]`. |
| Rate limit usava o identificador cru | Mesma normalização do lookup (NFKC, caixa, espaços). |
| `X-Forwarded-For` lido pela esquerda (forjável) | Leitura pela direita, pulando proxies confiáveis (pacote `http/clientip`). |
| Reset de senha verificava qualquer e-mail atual | Só verifica o endereço para o qual o link foi enviado. |
| Logout token sem `exp` e com `typ: JWT`; SSRF sem CGNAT, NAT64 e faixas reservadas | `exp` de 2 min, `typ: logout+jwt`, bloqueio ampliado. |
| `GET /logout` sem `id_token_hint` encerrava a sessão por qualquer link | Página de confirmação; só o POST da própria origem encerra a sessão. |
| Tempo de resposta do esqueci-senha revelava contas | Lookup, token e envio rodam depois da resposta. |
| Administradores sem cadastro de TOTP e sem anti-replay | Cadastro, confirmação e desativação pela console (migration `00012`), com senha e anti-replay por time step. |

### Segunda rodada (mesma data)

Auditoria automatizada sobre o commit `f937b66` (29 achados; os 6 dos scripts da skill em `.agents/` ficaram fora do escopo). Cada achado foi conferido no código antes da correção; as regressões novas falham sem a correção.

| Achado | Correção |
|---|---|
| Cookie de setup de MFA obtido antes da ativação substituía o TOTP ativo e os códigos de recuperação | `/mfa/setup` (página, QR e envio) recusa e apaga o desafio quando já há fator ativo. |
| Sessões administrativas e de usuário abertas antes da ativação do TOTP continuavam válidas | Sessão admin sem `mfa_verified_at` é recusada quando o admin tem MFA. Ativar ou trocar o fator revoga as demais sessões (usuário: com refresh/access tokens e back-channel logout), mantendo só a que confirmou. |
| Troca ou desativação do TOTP ativo só com a senha (usuário e administrador) | Exige também código atual do fator ativo (usuário: ou código de recuperação), com consumo do time step. |
| Desafio de MFA sem estado sobrevivia a troca ou redefinição de senha | O cookie assinado carrega um resumo da credencial de senha, conferido a cada leitura. |
| `PATCH` de realm deixava realm admin alterar o `status` | Alterar `status` exige administrador global. |
| Link de reset válido após mudança do e-mail de recuperação ou troca de senha | `ResetPassword` recusa token cujo destinatário não é mais o e-mail atual; `ChangePassword` consome os tokens pendentes. |
| Refresh mantinha escopos removidos de `allowed_scopes` | `LockRefreshGrant` filtra os escopos pelos permitidos atuais do client. |
| Login CSRF no login administrativo; POST de logout sem token quando falta `Sec-Fetch-Site` | Login exige `application/json` e recusa `cross-site`; a confirmação de logout envia token double-submit, exigido no POST sem `id_token_hint`. |
| Sem limite em `/token` e `/introspect`, na verificação da senha atual e no `EnrollMFA` admin; variantes de CPF/telefone com buckets distintos | Limites por IP (600/min) e realm+IP (300/min) nos endpoints; orçamento por usuário na senha atual; `EnrollMFA` usa o limite de MFA; identificadores numéricos perdem separadores na chave. |
| Mapa do rate limiter crescia além do teto dentro da janela | Ao passar do teto, remove os buckets vistos há mais tempo até 90% do limite. |
| IPv6 com zone ID escapava do bloqueio SSRF | Endereço com zona é bloqueado. |
| `ENV` ausente caía em `development` | A imagem Docker define `ENV=production`; o binário sem `ENV` continua em `development` (documentado no checklist). |

Limitação conhecida: revogar todas as sessões sem trocar a senha não invalida um desafio de MFA já emitido; ele ainda exige um código TOTP novo, e quem o detém conhece a senha.

O trabalho restante inclui a suíte oficial OIDC, restore integral, navegador, validação de múltiplas instâncias, benchmarks e reauditoria independente.

As regressões de grants do Goose, bootstrap, consumo do código sob falha de assinatura, revogação de família após reuso, publicação de schema, troca de senha sob falha de auditoria e expiração de JWKS falharam na base anterior e passaram com a implementação desta etapa. A suíte completa com `-race`, SPA compilada e PostgreSQL 19 sob `identra_app` passou. Os PostgreSQL usados para essa verificação foram descartáveis e inicializados com dados sintéticos.
