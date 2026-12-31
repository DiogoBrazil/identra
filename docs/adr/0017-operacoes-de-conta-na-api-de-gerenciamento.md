# ADR 0017 — Operações de Conta na API de Gerenciamento e `auth_time` no Access Token

- **Status:** Aceito
- **Data:** 2026-12-17
- **Complementa:** ADR-0006 (access tokens JWT), ADR-0008 (claims e recuperação), ADR-0009 (contas de serviço), ADR-0016 (login único)

## Contexto

Uma aplicação que guarda o próprio cadastro de usuários e usa o Identra só para identidade (o caso da `portal-nfse-api`, que sai do Keycloak) precisa de quatro coisas que a API de gerenciamento não oferecia:

1. achar a conta de um e-mail antes de criá-la, sem paginar todos os usuários;
2. reenviar o convite de um usuário que perdeu ou deixou expirar o link;
3. encerrar as sessões de quem perdeu o acesso à aplicação;
4. exigir login recente em operações sensíveis. O `auth_time` estava no ID token, mas não no access token, que é o que chega à API.

As três primeiras só existiam na API administrativa, que exige a sessão do console.

## Decisão

1. **`GET /api/v1/users?email=`** (`identra:users:read`). Devolve zero ou um usuário, no mesmo formato da listagem e com os atributos sensíveis mascarados.
   - Usa o índice do identificador de login (`LookupByLoginIdentifier`) e confirma que o valor encontrado está no atributo `recovery_email_attribute`. A comparação não diferencia maiúsculas.
   - Exige que esse atributo seja o identificador de login do schema publicado. Caso contrário, responde `412 email_lookup_unavailable`, sem varrer os usuários.
   - É `GET` porque a assinatura HTTP só aceita corpo na criação e no `PATCH`. O e-mail vai na query string, como no Keycloak. O Identra não registra queries, mas proxies devem ser configurados para não registrá-las.
2. **`POST /api/v1/users/{id}/send-invite`** (`identra:users:write`, sem corpo, `202`). A escolha depende do estado da conta:
   - **e-mail não verificado:** envia o link de verificação, que define a primeira senha se ainda não houver;
   - **e-mail verificado:** envia um link de redefinição de senha (`RecoveryService.SendPasswordReset`).

   A resposta informa qual dos dois saiu. O envio aplica o mesmo limite por usuário dos fluxos self-service (`auth.verify.resend` ou `auth.recovery.user`), além dos limites da API de gerenciamento.

   Responde `409 user_disabled` para conta desabilitada, `412` quando o domínio ou a instância não envia o e-mail e `422 no_email_address` para usuário sem e-mail. A redefinição continua indo só para endereço verificado (V-2).
3. **`POST /api/v1/users/{id}/sessions/revoke`** (`identra:users:write`, sem corpo, `204`). Reusa `RevokeAllSessions`, como o console:
   - revoga as sessões, os refresh tokens e os access tokens opacos;
   - cancela a alteração de e-mail pendente;
   - envia Back-Channel Logout.
4. **`auth_time` no access token JWT e na introspecção** (RFC 9068 §2.2.1). O valor vem da sessão do login, e uma renovação mantém o original. Tokens de conta de serviço não o trazem. A claim continua reservada: um mapeamento não pode criá-la nem alterá-la.
5. **Auditoria.** As três operações são registradas com `actor_type = client`, como as demais escritas da API de gerenciamento.

## Consequências

- **Compatibilidade.** As mudanças só acrescentam rotas e uma claim. A listagem sem `email` e as respostas existentes não mudam. Um servidor de recursos que ignora `auth_time` não é afetado.
- **Enumeração.** Quem tem `identra:users:read` já podia listar todos os usuários. A busca não amplia o que a permissão revela.
- **Domínios com login por outro campo** (CPF, telefone) não têm busca por e-mail. Se for necessária, ela exigirá um índice próprio do atributo de e-mail.
- **Revogação.** Depois de `sessions/revoke`, um JWT de acesso já emitido vale até expirar, como em qualquer revogação de sessão (ADR-0006).
