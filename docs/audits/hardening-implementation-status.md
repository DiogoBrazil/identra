# Identra — Progresso do hardening

Base de comparação é o commit `8552aaf`. O [relatório de auditoria](technical-security-audit.md) permanece como referência dos achados. A implementação está em andamento e ainda tem bloqueadores de produção.

| Achado | Alteração nesta etapa | Evidência ou trabalho restante |
|---|---|---|
| A01 | Contenção parcial. Realms `required` recusam login, cadastro e grants de fator único. | Falta implementar enrollment, desafios, verificação dos fatores e obrigatoriedade administrativa. Realms que exigem MFA ficam indisponíveis para autenticação de fator único até a entrega do fluxo. |
| A02 | Refresh com família persistida, trava por família, validação do client e dos vínculos, revogação e auditoria com commit antes de `invalid_grant`. | Regressão concorrente em PostgreSQL 19 verificou família, access tokens e evento após a resposta. Faltam os ensaios ampliados de falhas e múltiplas instâncias. |
| A03 | O code exchange mantém o vínculo de sessão. O refresh e os endpoints online exigem sessão ativa do mesmo usuário e realm. Consentimento explícito e finalização do pedido compartilham transação. | Testes verificaram efeitos persistidos da emissão, unicidade da conclusão e consentimento. Faltam o cutover integral de sessões legadas, a matriz de desativação e o ensaio com consumidores JWT locais. |
| A04 | Em aberto. | A CLI atual ainda não cobre todas as dependências da Master Key. |
| A05 | Compose de produção usa provisionamento próprio com passwords independentes em secrets. | O script inicializou PostgreSQL 19 limpo, e as migrations e a suíte real autenticaram como as roles separadas. Falta o ensaio completo de implantação Compose e rotação de credenciais de um volume existente. |
| A06 | Adaptador transacional usa APIs públicas da ZITADEL OIDC. Código é consumido após validação, e resposta só é entregue após commit. | Em banco real, perda da chave de assinatura deixou o código resgatável. Após restaurar a chave, duas requisições concorrentes produziram apenas um grant. |
| A07 | Em aberto. | Falta cadastrar resource servers, emitir credenciais próprias e autorizar introspection pela audience. |
| A08 | Publicação valida os perfis e utiliza lock por realm com rechecagem de versão. Lookup rejeita correspondências ambíguas e vincula valor normalizado à definição. | PostgreSQL 19 rejeitou ambiguidade e publicação incompatível, preservando o schema anterior. Faltam ensaios concorrentes com publicação interrompida e o procedimento de transformação explícita de dados. |
| A09 | Removidos grants implícitos de runtime sobre Goose. FKs compostas protegem as novas famílias. | Verificado em banco real com grants de uma base antiga e instalação limpa. Faltam as demais FKs do plano, autorização do outbox e a matriz completa de isolamento. |
| A10 | Em aberto. | Faltam o fluxo público de recuperação, as transações de ações e os workers com posse persistida. |
| A11 | Discovery lista apenas code e refresh, e o endpoint de token restringe métodos e grants. | Teste de contrato valida os metadados principais. Faltam o perfil RFC 9068 completo e testes oficiais. |
| A12 | Hostname administrativo HTTPS separado em produção, com roteamento validado pelo `Host`. | Teste de roteamento cobre origens cruzadas e cabeçalho encaminhado. O smoke da imagem confirmou readiness, SPA e recusa de rotas nos hosts errados. Falta navegador real. |
| A13 | Unicidade de chave ativa e janela de `verify_only` aplicada a JWKS. | Rotações simultâneas e expiração de publicação testadas em PostgreSQL 19. Faltam janela mínima ligada ao contrato dos RPs e revogação online por `kid`. |
| A14 | Endpoint de tokens envia `no-store` e `no-cache`. | Faltam aplicação de `allowed_origins`, limites compartilhados e cache uniforme da API administrativa. |
| A15 | Rehash e criação de sessão conferem o hash que foi verificado. Troca de senha, revogação das outras sessões e auditoria confirmam juntas. | Falha de auditoria manteve a senha anterior e as sessões em banco real. Faltam testes de concorrência para todos os writers e renovação da sessão corrente. |
| A16 | Em aberto. | Faltam entrega durável e escopo preciso de logout SSO e RP. |
| A17 | Bootstrap e proteção do último administrador compartilham lock de instância. | Teste concorrente do bootstrap confirmou um vencedor e um evento. Faltam a autorização de enrollment administrativo e teste concorrente de desativação. |
| A18 | Em aberto. | Faltam expurgo, medições e atualização do ADR de revogação local. |
| A19 | Contexto Docker reduzido por allowlist, bases fixadas por digest e SPA compilada em estágio próprio. | Build local aprovado. Faltam evidência de reprodutibilidade e ensaio Compose. |
| A20 | Em aberto. | Faltam atualização dos ADRs e documentação de operação e ameaça consolidadas. |
| A21 | Go 1.27.4 fixado no builder e na CI, com gate de advisories em fonte e binário. | `govulncheck` aprovado na fonte e no binário extraído da imagem. O artefato confirmou Go 1.27.4, `CGO_ENABLED=0` e link estático. |
| A22 | UserInfo e ID tokens filtram atributos sensíveis pela definição publicada. | Faltam cifra dos originais, aplicação uniforme de visibilidade nas interfaces e verificação de e-mail. |

O trabalho restante inclui a suíte oficial OIDC, restore integral, navegador, validação de múltiplas instâncias, benchmarks e reauditoria independente.

As regressões de grants do Goose, bootstrap, consumo do código sob falha de assinatura, revogação de família após reuso, publicação de schema, troca de senha sob falha de auditoria e expiração de JWKS falharam na base anterior e passaram com a implementação desta etapa. A suíte completa com `-race`, SPA compilada e PostgreSQL 19 sob `identra_app` passou. Os PostgreSQL usados para essa verificação foram descartáveis e inicializados com dados sintéticos.
