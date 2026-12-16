# ADR 0015 — Autogerenciamento de Dados da Conta e Alteração Verificada de E-mail

- **Status:** Aceito
- **Data:** 2026-12-16
- **Relacionado:** ADR-0003 (Multi-realm e RLS), ADR-0005 (Dynamic User Schema), ADR-0008 (Claims, Tokens, Sessões e Recuperação), ADR-0014 (Rate Limiting Híbrido)

---

## Contexto

Anteriormente no Identra:
1. Os presets/starter do Admin Console criavam o atributo `email` com `editable_by_user: false`, restringindo sua alteração ao administrador.
2. Quando um domínio configurava `editable_by_user: true` para o `recovery_email_attribute`, a edição via `POST /account/profile` substituía o endereço imediatamente na tabela `users`, limpava `email_verified_at` e deixava o próximo login bloqueado até nova verificação.
3. Usuários de autocadastro (criados sem senha) cujo link inicial de verificação expirava não tinham um caminho público seguro na página de login para solicitar reenvio.
4. `CompleteMFALogin`, `ValidateSession` e `activeSessionSQL` (OIDC) não revalidavam `email_verified_at IS NOT NULL`, e `ClaimMappings` customizados não impediam atributos `editable_by_user: true` (achado `F-01` de auditoria interna).

---

## Decisão

1. **Solicitação pendente em tabela própria (`email_change_requests`, migration `00022`):**
   - Toda alteração de `recovery_email_attribute` pelo próprio usuário exige reautenticação (senha atual + código TOTP/recuperação quando MFA está ativo) e cria uma solicitação pendente com RLS (`FORCE ROW LEVEL SECURITY`) e índice parcial único `(realm_id, user_id) WHERE status = 'pending'`.
   - O e-mail atual verificado permanece intacto e funcional para login e recuperação de senha até a confirmação; o novo endereço pendente não autentica e não recebe recuperação de senha antes de confirmado.
   - `identity.Service.UpdateUser` bloqueia mutação direta do `recovery_email_attribute` em `SelfEdit: true` (`ErrEmailChangeRequiresVerification`); administradores e contas de serviço (`SelfEdit: false`) continuam podendo gerenciar qualquer atributo (invalidando pendências obsoletas na mesma transação).

2. **Separação explícita de finalidades em `action_tokens` e veto pelo e-mail anterior (OWASP):**
   - `action_tokens.purpose` distingue explicitamente `'password_reset'`, `'identifier_verification'`, `'email_change'` e `'email_change_cancel'`, com FK composta `(realm_id, request_id)` para `email_change_requests (realm_id, id)`.
   - Na solicitação, são enfileirados na mesma transação (Transactional Outbox): um link de confirmação ao novo e-mail (`/verify-email-change`) e um alerta de segurança ao e-mail anterior contendo link de cancelamento/veto (`/cancel-email-change`).
   - `GET` nunca consome tokens (proteção contra scanners de e-mail); efetivação e veto exigem `POST` com validação CSRF.

3. **Unicidade atômica sem squatting:**
   - Solicitações pendentes não reservam o novo endereço em `user_unique_attributes` (evitando bloqueio malicioso de terceiros).
   - Na confirmação, uma única transação adquire advisory lock compartilhado de versão de schema, consome o token, revalida o estado da conta e regrava `user_unique_attributes`, onde `UNIQUE (realm_id, attribute_id, normalized_value)` garante exclusividade absoluta sob concorrência (`23505` → rollback completo preservando o e-mail original).

4. **Revogação condicional de sessões e impacto OIDC:**
   - `sub` (`user.ID`) nunca é alterado.
   - Ao confirmar o novo e-mail, se a requisição partir da **mesma sessão reautenticada** que iniciou o pedido (`requested_session_id`), apenas essa sessão é preservada e todas as demais sessões, famílias de refresh token, refresh tokens e access tokens são revogados atomicamente com disparo de OIDC Back-Channel Logout.
   - Se confirmado em outro navegador ou sem a sessão solicitante, **todas** as sessões e tokens do usuário são revogados e nenhuma sessão é criada automaticamente a partir do token.

5. **Endurecimento de verificação obrigatória e privacidade de claims:**
   - `CompleteMFALogin`, `ValidateSession` e `activeSessionSQL` exigem `email_verified_at IS NOT NULL` sempre que o domínio configura `recovery_email_attribute`.
   - Adicionado reenvio público anti-enumeração (`GET/POST /realms/{slug}/resend-verification`) com entrega assíncrona em goroutine e rate limiting global no PostgreSQL (`PolicyAuthVerifyResendPublic`, `PolicyAuthEmailChangeRequest`, `PolicyAuthEmailChangeResend`).
   - `CustomClaimSource` recusa atributos `EditableByUser == true` em `ClaimMappings` customizados (`F-01`), e `reservedAttributeNames` foi expandido com nomes internos/de verificação/privilégios.

---

## Riscos Residuais

- **Access tokens JWT (`at+jwt`) já emitidos:** resource servers que validam JWTs apenas localmente (sem `/introspect`) continuarão aceitando tokens emitidos antes da troca até seu `exp` curto (padrão 300 s). Aplicações com requisito de revogação imediata devem usar `access_token_format: "opaque"`, `/introspect` ou Back-Channel Logout.
