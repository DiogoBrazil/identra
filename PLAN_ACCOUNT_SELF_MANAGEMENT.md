# Plano de Implementação — Autogerenciamento de Dados da Conta e Alteração de E-mail

## 1. Objetivo

Evoluir o autogerenciamento da conta de usuário no Identra (backend e frontend da página Account) para permitir que o próprio usuário gerencie seus dados pessoais — incluindo a alteração segura e verificada do endereço de e-mail principal/de recuperação (`recovery_email_attribute`) — preservando integralmente:

- O controle administrativo do domínio de identidade (Admin Console, Admin API e Management API).
- O isolamento multi-realm com Row-Level Security (`FORCE ROW LEVEL SECURITY`).
- A unicidade atômica e transacional no PostgreSQL 19.
- A proteção contra tomada de conta (ATO), elevação de privilégios, enumeração de contas, CSRF e replay.

---

## 2. Decisões Técnicas e de Segurança

1. **Notificação ao e-mail anterior com veto (OWASP):** ao solicitar alteração de e-mail, envia-se um link de confirmação ao **novo endereço** e um alerta de segurança imediato ao **endereço anterior** contendo um link de cancelamento (veto) de uso único (`GET` somente leitura + `POST` com CSRF). A confirmação efetiva ocorre no novo endereço (somada à reautenticação com senha atual + MFA na solicitação), evitando travar usuários legítimos que perderam acesso à caixa antiga.
2. **Política de sessões e tokens após confirmação:** se o link de confirmação for concluído na **mesma sessão reautenticada** que iniciou o pedido (`requested_session_id`), essa sessão é preservada e todas as demais sessões, famílias de refresh token, refresh tokens e access tokens são revogados atomicamente (com disparo de OIDC Back-Channel Logout). Se confirmado em outro navegador ou sem a sessão solicitante, **todas** as sessões e tokens do usuário são revogados e o usuário é encaminhado para novo login.
3. **Habilitação em domínios novos e existentes:** o atributo `recovery_email_attribute` respeita `editable_by_user` no schema do domínio; os presets/starter do Admin Console passam a criar `email` com `editable_by_user: true`; e a migration `00022_email_change_requests.sql` atualiza apenas o atributo `recovery_email_attribute` (quando `visible_to_user = true`) nos schemas publicados existentes, permitindo que administradores desabilitem por domínio caso desejem.
4. **Endurecimento contra elevação de privilégios (`F-01`):**
   - Expansão de `reservedAttributeNames` para bloquear atributos internos/de verificação/privilégios (`email_verified`, `email_verified_at`, `phone_number_verified`, `pending_email`, `mfa_enabled`, `totp_pending_secret`, `is_admin`, `permissions`, `privileges`, `authorities`, `scopes`) em novos rascunhos de schema.
   - Bloqueio de atributos com `EditableByUser == true` em mapeamentos customizados de claims OIDC (`ClaimMappings`), mantendo `StandardClaims` (`name`, `email`, `phone_number`, etc.) operacionais.
   - Bloqueio explícito de mutação direta do `recovery_email_attribute` via `POST /account/profile` (`ErrEmailChangeRequiresVerification`).
5. **Obrigatoriedade de verificação de e-mail sem contorno:** `CompleteMFALogin`, `ValidateSession` e `activeSessionSQL` (OIDC `/authorize`, `/token` refresh, `/userinfo`, `/introspect`) passam a exigir `email_verified_at IS NOT NULL` sempre que o domínio configurar `recovery_email_attribute`. Durante uma troca de e-mail pendente, o endereço antigo verificado permanece intacto (mantendo `email_verified_at` preenchido).
6. **Reenvio público na página de login:** endpoint `GET/POST /realms/{slug}/resend-verification` com resposta neutra (anti-enumeração), entrega assíncrona em background e rate limiting global no PostgreSQL, resolvendo também usuários de autocadastro sem senha cujo link inicial expirou.

---

## 3. Alterações Planejadas por Camada

### 3.1. Banco de Dados (`migrations/00022_email_change_requests.sql`)
- Criar tabela `email_change_requests` com RLS + `FORCE ROW LEVEL SECURITY` (`identra.realm_id`), grants para `identra_app`, índice único parcial `(realm_id, user_id) WHERE status = 'pending'` e índice de expiração para limpeza de manutenção.
- Expandir `action_tokens.purpose` para `('password_reset', 'identifier_verification', 'email_change', 'email_change_cancel')` e adicionar coluna `request_id UUID` com FK composta `(realm_id, request_id)` para `email_change_requests (realm_id, id)`.
- Atualizar `user_schema_versions.definition` (escopado por realm via `set_config('identra.realm_id', ...)`) para definir `editable_by_user = true` apenas no atributo `recovery_email_attribute` de schemas publicados onde `visible_to_user = true`.

### 3.2. Domínio & Templates de E-mail (`internal/domain/`)
- `entities/identity/schema.go` e `user.go`: expansão de nomes reservados, `CustomClaimSource` e `ErrEmailChangeRequiresVerification`.
- `entities/oidc/oidc.go`: aplicar `CustomClaimSource` em `ClaimMappings`.
- `entities/auth/auth.go`: constantes (`PurposeEmailChange`, `PurposeEmailChangeCancel`, `EmailChangeTTL`, `EmailChangeResendCooldown`), entidades (`EmailChangeRequest`, `EmailChangePreview`, `EmailChangeResult`) e erros sentinela.
- `entities/notify/notify.go`: templates `email_change_confirm` (novo e-mail) e `email_change_notice` (e-mail anterior com link de cancelamento) em `pt-BR` e `en`.

### 3.3. Portas, Rate Limiting e Repositórios PostgreSQL
- Políticas globais (`ScopeGlobal`, PostgreSQL GCRA): `PolicyAuthEmailChangeRequest`, `PolicyAuthEmailChangeResend`, `PolicyAuthVerifyResendPublic`.
- Novo `internal/adapters/outbound/postgres/email_change_repository.go` com efetivação transacional atômica (lock de versão de schema + consumo de token + lock de request/user + revalidação de unicidade via `user_unique_attributes` + `revokeSessionsTx`).
- Atualização de `identity_repository.go` (cancelar solicitações pendentes se Admin/Management alterar o e-mail), `oidc_repository.go` (`activeSessionSQL`) e `maintenance_repository.go` (retenção de `email_change_requests`).

### 3.4. Casos de Uso & Wiring (`internal/application/usecase/`, `internal/bootstrap/`)
- Novo `internal/application/usecase/auth/email_change.go` (`EmailChangeService`).
- Atualização de `auth/verification.go` (`RequestPublicResend`), `auth/service.go` (`CompleteMFALogin`, `ValidateSession`, `ReauthenticateForSensitiveChange`), `identity/service.go`, `identity/publish_guard.go`, `client/service.go`, `notify/service.go` e `bootstrap/app.go`.

### 3.5. HTTP Handlers & Frontend (`internal/adapters/inbound/http/auth/`, `web/auth/`, `web/admin/`)
- Novo `email_change_handler.go` com rotas `/account/email/{change,resend,cancel}`, `/verify-email-change` e `/cancel-email-change`.
- Atualização de `verification_handler.go` (`/resend-verification`) e `handler.go` (seção dedicada de e-mail no Account, notices seguros, mensagens de erro amigáveis).
- Templates SSR: atualização de `account.html` e `login.html`; novos `verify_email_change.html`, `cancel_email_change.html` e `resend_verification.html`; traduções em `i18n.go` e estilos CSP-safe em `auth.css`.
- Admin Console: atualização de `web/admin/src/lib/schema.ts` e rebuild de `web/admin/dist/`.

---

## 4. Riscos Residuais

- **Access tokens JWT (`at+jwt`) já emitidos:** resource servers que validam JWT localmente sem consultar `/introspect` aceitarão o token anterior até seu `exp` curto (padrão 300s). Mitigado por revogação imediata de sessões, refresh tokens, tokens opacos, `/introspect`, `/userinfo` e OIDC Back-Channel Logout.
- **Unicidade de endereços pendentes:** solicitações pendentes não reservam o e-mail na tabela única para evitar *squatting*/DoS; a unicidade definitiva é garantida atomicamente na confirmação via constraint `UNIQUE (realm_id, attribute_id, normalized_value)`.

---

## 5. Estratégia de Validação

- Testes unitários, HTTP e OIDC (`go test -count=1 -race ./internal/... ./web/...`).
- Testes de integração PostgreSQL 19 (migração, RLS entre realms, concorrência real de confirmação simultânea, claims OIDC e revogação).
- Validação de frontend (`make web-check`, `make web-build`, `node --check web/auth/static/auth.js`) e inspeção visual responsiva em Chromium headless (Desktop/Tablet/Mobile, múltiplos domínios e estados de interface).
- Atualização de documentação técnica (`docs/ARCHITECTURE.md`, `docs/OPERATIONS.md`, `docs/INTEGRACAO-OIDC.md`, `SECURITY.md` e ADR 0015).
