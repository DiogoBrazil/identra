# ADR-0008: Claims Configuráveis, Ciclo de Vida de Tokens, Logout por Sessão e Recuperação por E-mail

- **Status:** Aceita
- **Data:** 2026-12-07
- **Complementa:** ADR-0006

## Contexto
Os atributos do schema dinâmico chegavam apenas ao UserInfo, o logout RP revogava todas as sessões do usuário (ou nenhuma, sem `id_token_hint`), o ID token não carregava `sid`, refresh tokens não renovavam a inatividade da sessão e a recuperação de senha não tinha fluxo público. Era preciso configurar claims e tokens por realm e por client sem expor dados sensíveis, e encerrar sessões sem depender só da expiração do access token.

## Decisão
1. **Claims em duas camadas.**
   - O **realm** mapeia claims padrão OIDC (`name`, `email`, `phone_number`…) para atributos do schema (`settings.standard_claims`). Com `standard_claims` ausente vale o mapeamento legado por nome igual. Cada claim exige o escopo padrão correspondente (`profile`, `email`, `phone`) e um atributo de tipo compatível.
   - O **client** escolhe se as claims padrão também vão ao ID token (`standard_claims_in_id_token`) e ao access token (`standard_claims_in_access_token`). Elas sempre vão ao UserInfo. O client também define claims personalizadas (`claim_mappings`) com escopo exigido e destinos (`access_token`, `id_token`, `userinfo`); mapeamentos antigos sem destinos mantêm ID token + UserInfo.
   - **Atributos sensíveis nunca viram claim.** A regra vale na API administrativa, na publicação do schema (que recusa remover, tornar sensível ou mudar o tipo de um atributo ainda referenciado) e na emissão dos tokens. Nomes de claims reservados do protocolo e claims padrão não podem ser usados em mapeamentos personalizados.
2. **Tokens.**
   - O access token é JWT por padrão (60–900 s). O client pode optar por **access token opaco** (`access_token_format: "opaque"`), validado por introspecção/UserInfo, sem claims e com revogação imediata.
   - O ID token dura 60–900 s e passa a carregar `sid`.
   - O refresh token dura 300 s a 30 dias e pode ser desligado por client (`refresh_token_enabled: false`, que também recusa `offline_access`). Sua validade nunca ultrapassa a da sessão SSO.
   - Cada uso de refresh token renova a inatividade da sessão, até o limite absoluto. Sessões expiradas ou revogadas não emitem novos tokens.
   - A rotação com detecção de reuso (revogação da família) se mantém.
3. **Logout.**
   - `/logout` encerra **uma** sessão SSO: a do `sid` do `id_token_hint` (validado contra o `sub` do hint) e/ou a do cookie do navegador. Na mesma transação revoga os tokens de todos os clients ligados a essa sessão (famílias e refresh tokens, access tokens JWT e opacos, `client_sessions`). Depois do commit, notifica por Back-Channel Logout e limpa o cookie no redirecionamento.
   - "Encerrar todas as sessões" é uma ação explícita: na página da conta (usuário) e em `POST /api/v1/admin/realms/{id}/users/{user_id}/sessions/revoke` (administrador).
   - A troca e a redefinição de senha encerram as sessões pelo mesmo caminho (`auth.RevokeSessionsTx`).
4. **Recuperação de senha** apenas por e-mail, via SMTP global configurado por variáveis de ambiente.
   - Cada realm habilita a recuperação e escolhe o atributo de e-mail.
   - A resposta não revela se a conta existe.
   - O token tem uso único e validade de 15 minutos. Consumo do token, troca da senha, revogação de sessões e tokens e auditoria acontecem em uma única transação.
   - O contexto OIDC (`authRequestID`) é preservado para devolver o usuário à aplicação.
   - Não há link de redefinição gerado pelo administrador.

## Consequências
- **Positivas:**
  - APIs podem receber dados do usuário no access token sem consultar o UserInfo.
  - Logout e revogação são imediatos para introspecção, UserInfo e refresh, e precisos por dispositivo.
  - Configurações inválidas são barradas antes de chegar aos tokens.
- **Negativas:**
  - Access tokens JWT validados localmente continuam aceitos até expirarem (no máximo 15 minutos). APIs que precisam de revogação imediata devem usar introspecção ou tokens opacos.
  - Claims no access token aumentam o tamanho do token e a exposição em logs de APIs; por isso são opt-in por client.
  - A entrega de Back-Channel Logout continua best effort (sem fila durável).

## Atualização de 15/12/2026

- **Recuperação restrita a e-mail verificado:** o envio do link de redefinição de senha exige que o endereço de e-mail do usuário esteja verificado (`EmailVerified`), mantendo a resposta anti-enumeração.
- **Autoexclusão de conta (`self_deletion_enabled`):** cada realm pode habilitar ou desabilitar a exclusão da própria conta pelo usuário no portal `/account`.
- **Reautenticação (step-up) no `/account`:** ações sensíveis da conta (como alteração de senha, MFA e autoexclusão) exigem reautenticação recente protegida por rate limiting global (`auth.account.reauth`, [ADR-0014](0014-rate-limiting-hibrido.md)).
- **Login-binding (`migrations/00020_login_binding.sql`):** solicitações OIDC pendentes são vinculadas ao navegador iniciador via cookie `identra_login_binding` e hash persistido em `auth_requests.login_binding_hash`, mitigando *login CSRF* e injeção de código de autorização.
- **Claims de lease no outbox (`migrations/00018_outbox_claims.sql`):** o `notification_outbox` adiciona `claim_token` e `lease_until` (com constraint de par consistente e índice parcial `idx_outbox_due`) para reserva segura entre workers concorrentes.
- **CSP `form-action` restrita no logout:** a página de confirmação de logout só inclui a origem de redirecionamento em `form-action` quando ela está efetivamente registrada para o client.
