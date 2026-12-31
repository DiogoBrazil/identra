# ADR 0015 — Autogerenciamento de Dados da Conta e Alteração Verificada de E-mail

- **Status:** Aceito
- **Data:** 2026-12-16 (revisado em 2026-12-17, migration `00023`)
- **Relacionado:** ADR-0003 (Multi-realm e RLS), ADR-0005 (Dynamic User Schema), ADR-0008 (Claims, Tokens, Sessões e Recuperação), ADR-0014 (Rate Limiting Híbrido), ADR-0016 (Atributos de identidade e login único)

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
   - `action_tokens.purpose` distingue explicitamente `'password_reset'`, `'identifier_verification'`, `'email_change'`, `'email_change_approve'` e `'email_change_cancel'`, com FK composta `(realm_id, request_id)` para `email_change_requests (realm_id, id)`.
   - Na solicitação, são enfileirados na mesma transação (Transactional Outbox): um link de confirmação ao novo e-mail (`/verify-email-change`) e um alerta de segurança ao e-mail anterior contendo link de cancelamento/veto (`/cancel-email-change`).
   - `GET` nunca consome tokens (proteção contra scanners de e-mail); efetivação e veto exigem `POST` com validação CSRF.

3. **Unicidade atômica sem squatting:**
   - Solicitações pendentes não reservam o novo endereço em `user_unique_attributes` (evitando bloqueio malicioso de terceiros).
   - Na confirmação, uma única transação adquire advisory lock compartilhado de versão de schema, consome o token, revalida o estado da conta e regrava `user_unique_attributes`, onde `UNIQUE (realm_id, attribute_id, normalized_value)` garante exclusividade absoluta sob concorrência (`23505` → rollback completo preservando o e-mail original).

4. **Revogação condicional de sessões e impacto OIDC:**
   - `sub` (`user.ID`) nunca é alterado.
   - Ao confirmar o novo e-mail, se a requisição partir da **mesma sessão reautenticada** que iniciou o pedido (`requested_session_id`), apenas essa sessão é preservada e todas as demais sessões, famílias de refresh token, refresh tokens e access tokens são revogados atomicamente com disparo de OIDC Back-Channel Logout.
   - Essa revogação vale quando o login é por e-mail. Com outro campo de login, as sessões são mantidas (ADR-0016).
   - Se confirmado em outro navegador ou sem a sessão solicitante, **todas** as sessões e tokens do usuário são revogados e nenhuma sessão é criada automaticamente a partir do token.

5. **Endurecimento de verificação obrigatória e privacidade de claims:**
   - `CompleteMFALogin`, `ValidateSession` e `activeSessionSQL` exigem `email_verified_at IS NOT NULL` sempre que o domínio configura `recovery_email_attribute` e o login é por e-mail (o ADR-0016 retirou a exigência quando o login é por outro atributo).
   - Adicionado reenvio público anti-enumeração (`GET/POST /realms/{slug}/resend-verification`) com entrega assíncrona em goroutine e rate limiting global no PostgreSQL (`PolicyAuthVerifyResendPublic`, `PolicyAuthEmailChangeRequest`, `PolicyAuthEmailChangeResend`).
   - `CustomClaimSource` recusa atributos `EditableByUser == true` em `ClaimMappings` customizados (`F-01`), com uma exceção: o `recovery_email_attribute` do domínio, porque seu valor só muda com verificação. Mesmo assim, a claim só é emitida com `email_verified_at` preenchido. Mapeamentos bloqueados geram um `WARN` por client e atributo, sem o valor.
   - Nomes internos, de verificação e de privilégio são recusados só em atributos novos (`CheckNewAttributeNames`, ao criar rascunho e publicar). Schemas publicados antes da regra continuam carregando e podem ser republicados.

6. **Confirmação pelo endereço atual (`email_change_current_confirmation`):**
   - `without_mfa` (padrão): contas sem MFA precisam confirmar também pelo e-mail atual (`/approve-email-change`), em qualquer ordem. Senha roubada e sessão aberta não bastam para tomar a conta. Segue a recomendação da OWASP: com MFA, o endereço atual só é avisado.
   - `never`: basta o novo endereço. O atual ainda recebe o aviso com link de cancelamento.
   - TOTP ativado ou trocado há menos de 7 dias não conta como MFA aqui, porque quem tem a senha poderia ativar o próprio fator. Fatores anteriores à migration `00023` (`confirmed_at` nulo) contam como antigos. O prazo é uma escolha do Identra.
   - A exigência é gravada na solicitação. Mudar a opção ou ativar MFA depois não altera pedidos em andamento.
   - O reenvio só alcança os lados que faltam. Links de cancelamento já enviados continuam válidos.
   - Quem perdeu o e-mail atual e não tem MFA precisa do administrador.

7. **Eventos de segurança encerram a solicitação:**
   - Troca ou redefinição de senha, encerramento de todas as sessões e desativação da conta cancelam a solicitação e seus tokens na mesma transação (`cancel_reason`).
   - Ao gravar a solicitação, o hash da senha conferida e a sessão são revalidados sob lock, para que uma troca de senha simultânea não deixe um pedido para trás.

8. **Regras atuais valem na conclusão:** confirmar e reenviar exigem que o atributo ainda seja o e-mail do domínio e editável pelo usuário. O `recovery_email_attribute` é relido dentro da transação.

9. **Avisos:** o endereço anterior é avisado quando a troca é concluída, e o endereço verificado é avisado quando um TOTP é ativado ou trocado. As mensagens não têm links.

10. **Ordem única de locks:** `users` (`FOR NO KEY UPDATE`) → `user_credentials` → `email_change_requests` → `action_tokens` → `user_sessions`. Fluxos que partem de um token leem o usuário sem lock, travam `users` e só então revalidam o token. Novos fluxos sobre essas tabelas devem seguir a mesma ordem.

---

## Riscos Residuais

- **Access tokens JWT (`at+jwt`) já emitidos:** resource servers que validam JWTs apenas localmente (sem `/introspect`) continuarão aceitando tokens emitidos antes da troca até seu `exp` curto (padrão 300 s). Aplicações com requisito de revogação imediata devem usar `access_token_format: "opaque"`, `/introspect` ou Back-Channel Logout.
- **Deploy gradual:** uma instância anterior à `00023` conclui a troca só com o novo endereço e ativa TOTP sem registrar a data. Todas as instâncias devem ser atualizadas antes de receber tráfego.
- **Troca do `recovery_email_attribute` do domínio:** resolvida no [ADR-0016](0016-atributos-de-identidade-e-login-unico.md).
- **Rollback da `00022`:** não desfaz `editable_by_user: true` no atributo de e-mail dos schemas publicados.
