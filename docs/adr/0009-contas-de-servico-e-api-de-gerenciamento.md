# ADR-0009: Contas de Serviço e API de Gerenciamento por Realm

- **Status:** Aceita. A autenticação por segredo e Bearer (itens 2 e "Negativas") foi substituída pelo [ADR-0010](0010-perfil-de-seguranca-de-clients.md).
- **Data:** 2026-12-10
- **Complementa:** ADR-0006, ADR-0008

## Contexto
> **Contrato vigente (atualizado em 2026-12-15).** Continuam valendo deste ADR a conta de serviço, as permissões `identra:*`, a checagem ao vivo, a ausência de escalada, o mascaramento fail-closed, a auditoria e os limites de requisições (agora sob as políticas `mgmt.read` e `mgmt.write` do [ADR-0014](0014-rate-limiting-hibrido.md)). A autenticação mudou:
>
> - o client se autentica por `private_key_jwt` (chave `client_auth`);
> - o token de serviço é DPoP (`cnf.jkt`);
> - toda chamada à API de gestão leva uma HTTP Message Signature (chave `http_signature`);
> - as criações exigem `Idempotency-Key`.
>
> Não existem segredo, `client_secret_basic` nem Bearer. Consulte o [ADR-0010](0010-perfil-de-seguranca-de-clients.md), o [ADR-0011](0011-proxy-reverso-e-tls-do-backend.md) (proxy e TLS) e o [runbook de operações](../OPERATIONS.md). As menções a segredo abaixo são históricas.

Uma API externa (resource server) já valida localmente os access tokens do Identra (ADR-0006). Faltava ela poder chamar o Identra em nome próprio para ler e manter usuários, clients e configurações do realm. A API administrativa (`/api/v1/admin`) só aceita a sessão por cookie do console, com CSRF e MFA, e o grant `client_credentials` não existia. Guardar login e senha de administrador numa aplicação daria poder sobre todos os realms a um segredo de aplicação.

## Decisão
1. **Conta de serviço no client.**
   - Um client **confidencial** com access token JWT pode ter `settings.service_account = {enabled, permissions}`.
   - As permissões são fixas: `identra:users:read|write`, `identra:clients:read|write` e `identra:realm:read|write`. Só o console admin as concede.
   - O prefixo de escopo `identra:` fica reservado: não pode aparecer em `allowed_scopes` nem em `default_scopes`. Assim, um token de usuário nunca carrega permissão de gerenciamento.
   - Com a conta de serviço ativa, `redirect_uris` passa a ser opcional.
   - Fica guardado no JSONB `settings`, sem migração.
2. **Grant `client_credentials`.**
   - (Histórico; hoje `private_key_jwt` + DPoP, ADR-0010.) O client se autenticava no `/token` do realm só por `client_secret_basic`. O handler é próprio, como os de code e refresh (`internal/adapters/inbound/oidc/service_account.go`).
   - O token emitido é um JWT `typ: at+jwt` com:
     - `sub = client_id`;
     - `aud = ["{issuer}/api/v1"]`, que nenhuma outra API aceita;
     - `scope` com as permissões concedidas, ou o subconjunto pedido.
   - A validade é a do access token do client. Não há refresh token nem ID token.
   - O token **não é gravado** (`issued_access_tokens` exige usuário). A revogação vem da checagem ao vivo descrita abaixo.
3. **API de gerenciamento por realm** (`/realms/{slug}/api/v1`, host público, `api/management-openapi.yaml`).
   - **Verificação do token:**
     - JWS ES256 com `typ at+jwt`, verificado com as chaves do realm;
     - `iss` do realm e `aud` da própria API;
     - `exp` e `nbf` com tolerância de 5 s;
     - `sub == client_id`.
   - **Checagem ao vivo a cada chamada:** o client precisa estar ativo, ser confidencial, manter a conta de serviço e ter a permissão tanto no token quanto nas configurações atuais. Desativar o client ou retirar uma permissão vale na hora.
   - **Rotas:** reaproveitam os casos de uso do console (usuários, clients e o próprio realm), incluindo validação estrita de paginação (`limit`/`offset`) e de endpoints de client (`allowed_origins`, `audiences`, `backchannel_logout_uri`).
     - Atributos sensíveis voltam mascarados como `[SENSITIVE]` com comportamento **fail-closed** (a resposta falha se a política de mascaramento não puder ser aplicada).
     - O realm não pode mudar de status.
     - Não há rota para criar nem apagar realms.
   - **Sem escalada:**
     - a API não cria nem altera contas de serviço;
     - não altera, desativa nem apaga um client com conta de serviço, e não gerencia credenciais de client (chaves públicas, ADR-0010);
     - nenhum client altera a si mesmo.
   - **Auditoria:** as escritas são auditadas com `actor_type = "client"` e o id do client. As recusas por permissão geram `management.access_denied`.
   - **Limite de requisições:** regido pelas políticas `mgmt.read` (`ip_prefix`: 100/s, burst 600; `client`: 40/s, burst 200) e `mgmt.write` (`ip_prefix`: 20/s, burst 120; `client`: 10/s, burst 60) em `ScopeLocal` (por instância), com `HTTP 429` + `Retry-After` dinâmico ([ADR-0014](0014-rate-limiting-hibrido.md)).

## Consequências
- **Positivas:**
  - Uma aplicação integra com o Identra só com `client_id` e chaves próprias (originalmente um segredo; hoje `private_key_jwt`, ADR-0010), limitada ao seu realm e às permissões dadas pelo admin.
  - Retirar acesso não depende da expiração do token.
  - A API admin por cookie fica intacta.
- **Negativas:**
  - Tokens de conta de serviço não aparecem na introspecção nem são revogáveis um a um. Para cortar o acesso, desative o client, retire a permissão ou revogue a chave `client_auth` (esta impede novos tokens).
  - Cada chamada faz uma leitura do client no banco.
  - (Histórico) A autenticação do client era só por segredo compartilhado; o ADR-0010 a substituiu por `private_key_jwt`, DPoP e HTTP Message Signatures.
