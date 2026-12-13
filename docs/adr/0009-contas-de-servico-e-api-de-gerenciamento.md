# ADR-0009: Contas de Serviço e API de Gerenciamento por Realm

- **Status:** Aceita como decisão histórica; autenticação por segredo foi substituída pelo plano de evolução de segurança
- **Data:** 2026-12-10
- **Complementa:** ADR-0006, ADR-0008

## Contexto
> Este ADR documenta o contrato original de dezembro de 2026. Não use suas instruções de `client_secret_basic`, segredo compartilhado ou Bearer para uma implantação atual. O perfil vigente está em [plano-evolucao-seguranca-identra.md](../../plano-evolucao-seguranca-identra.md) e no [runbook de operações](../OPERATIONS.md).

Uma API externa (resource server) já valida localmente os access tokens do Identra (ADR-0006). Faltava ela poder chamar o Identra em nome próprio para ler e manter usuários, clients e configurações do realm. A API administrativa (`/api/v1/admin`) só aceita a sessão por cookie do console, com CSRF e MFA, e o grant `client_credentials` não existia. Guardar login e senha de administrador numa aplicação daria poder sobre todos os realms a um segredo de aplicação.

## Decisão
1. **Conta de serviço no client.**
   - Um client **confidencial** com access token JWT pode ter `settings.service_account = {enabled, permissions}`.
   - As permissões são fixas: `identra:users:read|write`, `identra:clients:read|write` e `identra:realm:read|write`. Só o console admin as concede.
   - O prefixo de escopo `identra:` fica reservado: não pode aparecer em `allowed_scopes` nem em `default_scopes`. Assim, um token de usuário nunca carrega permissão de gerenciamento.
   - Com a conta de serviço ativa, `redirect_uris` passa a ser opcional.
   - Fica guardado no JSONB `settings`, sem migração.
2. **Grant `client_credentials`.**
   - O client se autentica no `/token` do realm só por `client_secret_basic`. O handler é próprio, como os de code e refresh (`internal/adapters/inbound/oidc/service_account.go`).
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
   - **Rotas:** reaproveitam os casos de uso do console (usuários, clients e o próprio realm).
     - Atributos sensíveis voltam como `[SENSITIVE]`.
     - O realm não pode mudar de status.
     - Não há rota para criar nem apagar realms.
   - **Sem escalada:**
     - a API não cria nem altera contas de serviço;
     - não altera, desativa, apaga nem gira o segredo de um client com conta de serviço;
     - nenhum client altera a si mesmo.
   - **Auditoria:** as escritas são auditadas com `actor_type = "client"` e o id do client. As recusas por permissão geram `management.access_denied`.
   - **Limite de requisições:** 1200 por minuto por IP e 600 por minuto por realm e IP.

## Consequências
- **Positivas:**
  - Uma aplicação integra com o Identra só com `client_id` e segredo, limitada ao seu realm e às permissões dadas pelo admin.
  - Retirar acesso não depende da expiração do token.
  - A API admin por cookie fica intacta.
- **Negativas:**
  - Tokens de conta de serviço não aparecem na introspecção nem são revogáveis um a um. Para cortar o acesso, desative o client, retire a permissão ou gire o segredo.
  - Cada chamada faz uma leitura do client no banco.
  - A autenticação do client é só por segredo compartilhado. `private_key_jwt` fica como evolução.
