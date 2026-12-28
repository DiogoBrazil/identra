// Playbook builder for /docs/llm/conta-de-servico.md (Service Account / Management API integration).
// Single source of truth: code comes directly from examples/go-service-account/ via examples.ts;
// operations reference is generated live from api/management-openapi.yaml via management-spec.ts;
// protocol invariants, error matrix and report template come from fragments.ts.
import { managementApiMarkdown } from '../../management-spec';
import {
	agentInstructions,
	finalReportSection,
	fromExample,
	fromSlice,
	identraStrictProfile,
	sharedErrorMatrix,
} from '../fragments';

export function buildServiceAccountMarkdown(): string {
	return [
		`# Identra — Guia de Integração de Conta de Serviço (API de Gerenciamento) para Agentes de Código

## 1. Objetivo da tarefa

Integrar um serviço backend (máquina a máquina, sem usuário interativo) à **API de gerenciamento de domínio do Identra** (\`{emissor}/api/v1\`), obtendo tokens via \`client_credentials\` com \`private_key_jwt\` + DPoP e assinando todas as requisições com **HTTP Message Signatures (RFC 9421)** e **Content-Digest (RFC 9530)**.

### Escopo e separação de responsabilidades

- Este guia é exclusivo para serviços que **administram usuários, aplicações comuns ou configurações do próprio domínio** no Identra.
- **Não** misture este fluxo com login de usuários (SPA) nem com validação de tokens de usuários em APIs (Servidor de Recursos).
- A conta de serviço atua **exclusivamente no próprio domínio de identidade** (\`/realms/{slug}/api/v1\`).
- **O que uma conta de serviço NÃO pode fazer:** gerenciar credenciais/chaves públicas de aplicações, criar/alterar/desativar/excluir contas de serviço, alterar a si mesma, mudar o status do domínio, criar/excluir domínios, alterar/remover fotos de perfil de usuários ou alterar o logotipo do domínio (operações exclusivas de administradores no console e, para a foto, do próprio usuário).
- **Checagem ao vivo:** a cada chamada à API de gerenciamento, o Identra revalida se a aplicação está ativa, se continua sendo conta de serviço, se as chaves não foram revogadas e se a permissão solicitada continua concedida.

### Arquitetura das três chaves ECDSA P-256 distintas

| Chave | Registrada no Identra? | Finalidade no console | Onde fica a chave privada | Função |
|---|---|---|---|---|
| **\`client_auth\`** | Sim (chave pública JWK) | **Autenticação da aplicação (\`client_auth · private_key_jwt\`)** | Cofre de segredos / HSM / KMS / arquivo \`0600\` fora do Git | Assinar asserções \`private_key_jwt\` em \`POST /token\` (e \`/introspect\`/\`/revoke\`, se usados) |
| **\`http_signature\`** | Sim (chave pública JWK) | **Assinatura HTTP (\`http_signature · RFC 9421\`)** | Cofre de segredos / HSM / KMS / arquivo \`0600\` fora do Git | Assinar toda requisição HTTP à API \`{emissor}/api/v1\` |
| **DPoP** | **Não** | Não registrada | Gerada em memória (efêmera por instância/processo) | Assinar provas DPoP (\`/token\` e chamadas à API) |

> **Requisito obrigatório do Identra:** as três chaves são ECDSA **P-256** e **devem possuir material criptográfico distinto**. O Identra rejeita cadastrar o mesmo thumbprint em duas finalidades e rejeita usar uma chave registrada como chave DPoP.`,

		agentInstructions('Go (somente biblioteca padrão)'),

		`### Uso de bibliotecas consolidadas

Prefira bibliotecas consolidadas do ecossistema da aplicação para ECDSA P-256, PKCS#8 PEM, JWS e RFC 9421 quando suportarem rigorosamente:
- \`private_key_jwt\` com \`alg: "ES256"\`, \`typ: "client-authentication+jwt"\` (bibliotecas que fixam \`typ: "JWT"\` são recusadas), \`aud\` igual ao **emissor** (bibliotecas que fixam a URL \`/token\` são recusadas), \`exp - iat <= 60s\` e \`jti\` único por tentativa;
- DPoP \`ES256\` com \`use_dpop_nonce\` no \`/token\` (regenerando **tanto** a asserção quanto a prova no retry);
- RFC 9421 com \`alg="ecdsa-p256-sha256"\`, \`tag="identra-management"\`, componentes \`@method\`, \`@scheme\`, \`@authority\`, \`@path\`, \`@query\`, \`authorization\`, \`dpop\` e condicionais (\`idempotency-key\`, \`if-match\`, \`content-type\`, \`content-digest\`).`,

		identraStrictProfile('service-account'),

		`## 2. Informações necessárias

Inspecione primeiro o projeto existente (variáveis de ambiente, secret manager, clientes HTTP). **Solicite ao desenvolvedor apenas as informações ausentes.** Nunca versione chaves privadas nem as imprima em logs.

| Informação | Obrigatória | Finalidade | Onde encontrar | Exemplo fictício (NÃO usar em produção) | Classificação |
|---|---|---|---|---|---|
| Emissor (\`IDENTRA_ISSUER\`) | Sim | Discovery, \`aud\` da asserção e base \`{emissor}/api/v1\` | Console → **Aplicações** → **Integração OpenID Connect** → **Emissor (Issuer)** | \`https://sso.example.com/realms/acme\` | Pública |
| \`IDENTRA_CLIENT_ID\` | Sim | \`iss\` e \`sub\` da asserção \`private_key_jwt\` | Console → **Aplicações** → **Identificador da aplicação (client_id)** | \`acme-sync\` | Pública |
| Chave privada \`client_auth\` | Sim | Assinar \`private_key_jwt\` | Gerada pelo serviço (cofre/KMS ou arquivo \`0600\` local) | \`secrets/client_auth.pem\` | **Sensível** |
| \`IDENTRA_CLIENT_AUTH_KID\` | Sim | Header \`kid\` da asserção | Console → **Gerenciar credenciais** → \`kid\` da chave \`client_auth\` | \`acme-sync-client-auth-2026-12\` | Pública |
| Chave privada \`http_signature\` | Sim (API de gestão) | Assinar requisições RFC 9421 | Gerada pelo serviço (cofre/KMS ou arquivo \`0600\` local) | \`secrets/http_signature.pem\` | **Sensível** |
| \`IDENTRA_HTTP_SIGNATURE_KID\` | Sim (API de gestão) | Parâmetro \`keyid\` do \`Signature-Input\` | Console → **Gerenciar credenciais** → \`kid\` da chave \`http_signature\` | \`acme-sync-http-signature-2026-12\` | Pública |
| \`IDENTRA_SCOPE\` | Opcional | Subconjunto de permissões \`identra:*\` a solicitar (vazio = todas as concedidas) | Console → **Editar aplicação** → **Conta de serviço (máquina a máquina)** | \`identra:users:read identra:users:write\` | Pública |
| Atributos do schema publicado do domínio | Sim (se criar/atualizar usuários) | Definir nomes e tipos exatos das chaves dentro de \`attributes\` em \`POST /users\` e \`PATCH /users/{user_id}\` (a API de gerenciamento não expõe endpoint para listar o schema) | Console → **Atributos do usuário** (versão publicada) | \`email\` (email, login_identifier), \`full_name\` (string) | Pública |`,

		`## 3. Configuração no console do Identra

1. **Cadastrar aplicação confidencial** (**Aplicações → Nova aplicação**):
   - **Identificador da aplicação (client_id)**: ex. \`acme-sync\`.
   - **Tipo de aplicação**: **Confidencial (backend)**.
   - **URIs de redirecionamento (uma por linha)**: opcional para conta de serviço que não faz login de usuários.
   - Marque **Conta de serviço: permitir client_credentials e a API de gerenciamento deste domínio de identidade** (ou, ao editar, em **Conta de serviço (máquina a máquina)** → **Habilitar conta de serviço**).
   - Selecione o **princípio do menor privilégio** nas permissões:
     - **Ler usuários** (\`identra:users:read\`) / **Gerenciar usuários** (\`identra:users:write\`)
     - **Ler aplicações** (\`identra:clients:read\`) / **Gerenciar aplicações** (\`identra:clients:write\`)
     - **Ler domínio de identidade** (\`identra:realm:read\`) / **Configurar domínio de identidade** (\`identra:realm:write\`)
   - Em **Tokens** → **Formato do token de acesso**: mantenha **JWT** (contas de serviço exigem JWT).
2. **Registrar as duas chaves públicas** (**Aplicações** → ação **Gerenciar credenciais**, requer admin global ou admin de domínio com **Delegação de credenciais de aplicações**):
   - No modal **Credenciais e chaves públicas**, em **Cadastrar nova chave pública P-256**, cadastre **duas chaves distintas**:
     1. **Finalidade:** \`Autenticação da aplicação (client_auth · private_key_jwt)\`, **Identificador da chave (kid)** (regex \`^[A-Za-z0-9._-]{1,128}$\`), **Chave pública JWK (JSON EC P-256)** (\`kty\`, \`crv\`, \`x\`, \`y\`, \`kid\`, \`use: "sig"\`, \`alg: "ES256"\`).
     2. **Finalidade:** \`Assinatura HTTP (http_signature · RFC 9421)\`, **Identificador da chave (kid)** diferente e JWK de um **segundo** par P-256.
   - Campos opcionais: **Descrição**, **Válida a partir de** (para agendar rotação) e **Expira em**.
3. **Rotação de chaves sem indisponibilidade:**
   1. Gere um novo par P-256 com novo \`kid\` (um \`kid\` revogado nunca pode ser reciclado).
   2. Cadastre a nova chave pública no console (opcionalmente com **Válida a partir de**).
   3. Atualize o \`kid\` e a chave privada no serviço e faça deploy.
   4. Após confirmar que a chave antiga não recebe mais tráfego, clique em **Revogar** na antiga (efeito imediato).`,

		`## 4. Implementação passo a passo

### Etapa 1 — Geração, carga e armazenamento seguro das chaves
- **Objetivo:** gerar chaves ECDSA P-256 em formato PKCS#8 PEM (permissão \`0600\` em disco ou diretamente no cofre/KMS), exportar apenas a parte pública como JWK para cadastro no console e carregar as chaves privadas na inicialização.
- **Segurança:** nunca versione arquivos \`.pem\` nem \`.env\`; em produção, carregue de secret manager/KMS/HSM.

${fromSlice('go-service-account/identra/jose.go', /^var b64 = /, /^\/\/ #region jws/, 'Referência de JWK, thumbprint RFC 7638 e carga/gravação PKCS#8 PEM (`examples/go-service-account/identra/jose.go`):')}

${fromSlice('go-service-account/identra/jose.go', /^\/\/ #region jws/, undefined, 'Referência de assinatura ES256 (r||s raw 64 bytes) e `RandomID` (`examples/go-service-account/identra/jose.go`):')}

${fromExample('go-service-account/main.go', 'keygen', 'Referência de comando `keygen` para geração inicial (`examples/go-service-account/main.go`):')}

### Etapa 2 — Variáveis de ambiente e inicialização do cliente
- **Objetivo:** carregar configuração, validar que as três chaves (\`client_auth\`, \`http_signature\` e \`dpop\`) têm thumbprints distintos, configurar cliente HTTP que **nunca siga redirecionamentos com credenciais** e consultar o discovery validando \`d.Issuer === cfg.Issuer\`.

${fromExample('go-service-account/.env.example', undefined, 'Referência de variáveis (valores fictícios de dev em `examples/go-service-account/.env.example`):')}

${fromExample('go-service-account/main.go', 'config', 'Referência de carregamento de config (`examples/go-service-account/main.go`):')}

${fromSlice('go-service-account/identra/client.go', /^\/\/ Config is what/, /^\/\/ #region token/, 'Referência de `Config`, `Discovery`, `Client`, `New`, `Discover` e `TokenResponse` (`examples/go-service-account/identra/client.go`):')}

### Etapa 3 — Asserção \`private_key_jwt\` e prova DPoP
- **Objetivo:** construir a asserção RFC 7523 / RFC 10070 e a prova DPoP RFC 9449 com todos os campos estritos exigidos pelo Identra.
- **Pontos críticos que quebram bibliotecas genéricas:**
  - Header da asserção exige \`typ: "client-authentication+jwt"\` (NÃO \`"JWT"\`) e \`kid\` da chave \`client_auth\`;
  - \`aud\` da asserção é **exclusivamente o emissor** (\`https://.../realms/{slug}\`), **nunca** a URL do \`/token\`;
  - \`exp - iat <= 60s\` e \`jti\` único a cada tentativa (inclusive no retry após \`use_dpop_nonce\`).

${fromExample('go-service-account/identra/proofs.go')}

### Etapa 4 — Obtenção, cache e reutilização do token (\`client_credentials\`)
- **Objetivo:** reutilizar o token em cache até ~30 s antes do vencimento (reduzindo latência e pressão de rate limit), tratando o desafio obrigatório \`400 use_dpop_nonce\` + \`DPoP-Nonce\` no \`/token\` com uma repetição usando **nova asserção e nova prova DPoP**.
- **Nota:** \`client_credentials\` devolve apenas \`access_token\` (\`token_type: "DPoP"\`, \`aud: ["{emissor}/api/v1"]\`, \`sub = client_id\`). Não existe \`refresh_token\` nem \`id_token\`. Se \`scope\` for omitido, o Identra concede todas as permissões atuais da conta; se pedir uma não concedida, responde \`400 invalid_scope\`.

${fromExample('go-service-account/identra/client.go', 'token')}

> **Recomendação de produção:**
> 1. No retry de \`use_dpop_nonce\`, verifique também que o cabeçalho \`DPoP-Nonce\` foi realmente recebido (\`c.nonce != ""\`) antes de repetir (no exemplo acima o \`if\` checa apenas \`tr.Error == "use_dpop_nonce"\`).
> 2. Evite manter o mutex global travado durante chamadas HTTP se o serviço tiver alta concorrência (use *singleflight* para coalescer renovações sem bloquear leitores quando um token ainda for válido).

### Etapa 5 — Assinatura HTTP (RFC 9421) e Content-Digest (RFC 9530)
- **Objetivo:** assinar **toda** requisição à API \`{emissor}/api/v1\` (inclusive \`GET\`) com a chave \`http_signature\`.
- **Regras estritas do Identra:**
  - Exatamente **uma** assinatura em \`Signature-Input\` e \`Signature\`, com o mesmo rótulo (ex.: \`sig1\`), <= 8192 bytes;
  - Parâmetros obrigatórios: \`created\`, \`expires\` (\`0 < expires - created <= 60s\`, skew ±5 s), \`nonce\` (1–256 chars, uso único), \`keyid\` (\`kid\` de chave \`http_signature\`), \`alg="ecdsa-p256-sha256"\`, \`tag="identra-management"\` — **nenhum parâmetro extra**;
  - Componentes cobertos obrigatórios:
    - **Sempre:** \`"@method"\`, \`"@scheme"\`, \`"@authority"\`, \`"@path"\`, \`"@query"\` (\`"?"\` quando não há query), \`"authorization"\`, \`"dpop"\` (**não** usar \`@target-uri\`!);
    - **Criações (\`POST /users\`, \`POST /clients\`):** incluir \`"idempotency-key"\` (\`^[A-Za-z0-9._-]{1,128}$\`);
    - **Quando \`If-Match\` for enviado (\`PATCH\`, \`DELETE\`, \`POST /clients/{client_id}/disable\`):** incluir \`"if-match"\`;
    - **Rotas com corpo (\`POST /users\`, \`POST /clients\`, \`PATCH\`):** incluir \`"content-type"\` e \`"content-digest"\` (\`sha-256=:<base64>:\` dos bytes exatos do corpo); **não** usar \`Content-Encoding\` (compressão é rejeitada).
    - **Rotas sem corpo (\`GET\`, \`DELETE\`, \`POST .../disable\`, \`POST .../send-invite\`, \`POST .../sessions/revoke\`):** corpo, \`Transfer-Encoding\` e \`Content-Digest\` são **proibidos**.
  - A prova DPoP na chamada à API de gerenciamento exige \`ath\` (hash do access token) e **não** exige \`nonce\`.

${fromExample('go-service-account/identra/httpsig.go')}

### Etapa 6 — Chamadas à API de gerenciamento, idempotência e concorrência
- **Objetivo:** montar URL, cabeçalhos, \`Content-Digest\`, prova DPoP e assinatura RFC 9421 na ordem correta, e tratar respostas RFC 9457 (\`application/problem+json\`).

${fromSlice('go-service-account/identra/client.go', /^\/\/ OAuthError is/, /^\/\/ #region call/, 'Referência de `OAuthError`, `Problem` (RFC 9457) e `Request` (`examples/go-service-account/identra/client.go`):')}

${fromSlice('go-service-account/identra/client.go', /^\/\/ #region call/, /^\/\/ #region introspect/, 'Referência de `Call` e `dropToken` (`examples/go-service-account/identra/client.go`):')}

${fromExample('go-service-account/main.go', 'list', 'Referência — Listar usuários (`examples/go-service-account/main.go`):')}

${fromExample('go-service-account/main.go', 'create', 'Referência — Criar usuário com `Idempotency-Key` (`examples/go-service-account/main.go`):')}

${fromExample('go-service-account/main.go', 'update', 'Referência — Atualizar usuário com `If-Match` / ETag (`examples/go-service-account/main.go`):')}

#### Regras operacionais essenciais da API de gerenciamento
- **Idempotência em retentativas:** em caso de falha de rede, timeout ou \`503\`, **reutilize a mesma \`Idempotency-Key\`** e o mesmo corpo, mas gere **novos** \`jti\` (DPoP), \`nonce\` (RFC 9421) e assinatura. Mesma chave com corpo diferente retorna \`409 idempotency_conflict\`. Conflitos de dados (\`409 duplicate_attribute\`, \`412 client_conflict\`) e \`5xx\` não ficam registrados, permitindo tentar novamente com a mesma chave.
- **Concorrência otimista (\`If-Match\` / \`version\`):** \`DELETE /users/{user_id}\`, \`DELETE /clients/{client_id}\` e \`POST /clients/{client_id}/disable\` **exigem** o cabeçalho \`If-Match\` com a versão atual (\`ETag\`, ex.: \`"3"\`). Em \`PATCH /users/{user_id}\`, \`PATCH /clients/{client_id}\` e \`PATCH /realm\`, informe \`If-Match\` (preferível, coberto pela assinatura) ou \`version\` no corpo JSON. Versão ausente: \`428 version_required\`; desatualizada: \`412 version_conflict\`.
- **Operações de ciclo de vida de conta:**
  - \`GET /users?email=<endereço>\` (\`identra:users:read\`): busca case-insensitive (0 ou 1 item); exige que o atributo de e-mail de recuperação seja o identificador de login do domínio (senão \`412 email_lookup_unavailable\`). **Não registre query strings em logs** de proxy/aplicação.
  - \`GET /users/{user_id}/avatar\` (\`identra:users:read\`, **sem corpo**): baixa o PNG sanitizado (até 256×256 px) da foto de perfil com \`ETag\` = \`avatar.sha256\` (\`304 Not Modified\` em \`If-None-Match\`) e \`Cache-Control: private, no-cache\`. Funciona mesmo quando \`public_url\` está desativada no domínio; retorna \`404 avatar_not_found\` se o usuário não tiver foto.
  - \`POST /users/{user_id}/send-invite\` (\`identra:users:write\`, **sem corpo**): \`202\` com \`delivery\`: \`email_verification\` (e-mail não verificado, 24 h) ou \`password_reset\` (verificado, 15 min). Recusa conta desabilitada (\`409 user_disabled\`), domínio sem SMTP/recuperação (\`412\`) ou usuário sem e-mail (\`422 no_email_address\`).
  - \`POST /users/{user_id}/sessions/revoke\` (\`identra:users:write\`, **sem corpo**): \`204\`; encerra sessões SSO, refresh tokens e tokens opacos do usuário (JWTs de acesso já emitidos continuam válidos até \`exp\`).
- **URLs públicas de mídia para frontends e sincronização local:**
  - **Logotipo do domínio:** \`GET /realm\` e \`PATCH /realm\` retornam \`logo.url\` (\`{emissor}/static/logo?v={sha256}\`), servido com \`Cross-Origin-Resource-Policy: cross-origin\` e cache \`immutable\`.
  - **Foto de perfil do usuário (opt-in por domínio):** somente quando o atributo \`avatar\` no schema publicado ativa **Disponibilizar URL externa para aplicações** (\`public_url: true\`), \`GET /users\` e \`GET /users/{user_id}\` retornam \`avatar.url\` (\`{emissor}/static/avatars/{token}\`, token opaco de 256 bits sem \`user_id\`, \`Cross-Origin-Resource-Policy: cross-origin\`, \`immutable\`) e o OIDC emite a claim \`picture\` sob o escopo \`profile\`. O token muda a cada troca de foto e a URL anterior passa a responder \`404\` imediatamente ao substituir/remover a foto ou desativar \`public_url\`. Com \`public_url: false\` (padrão), \`avatar.url\` é omitido (permanecendo \`avatar.sha256\`) e o download autenticado continua disponível em \`GET /users/{user_id}/avatar\`.
- **Limitações didáticas do exemplo \`Call()\` a endurecer em produção:**
  1. **Diagnóstico estruturado de \`401\`:** a API de gerenciamento envia \`WWW-Authenticate: DPoP realm="identra-management", error="<codigo>", algs="ES256"\` junto com o problema RFC 9457. Inspecione \`WWW-Authenticate\`: somente em \`error="invalid_token"\` (token expirado/revogado) descarte o cache (\`dropToken()\`) e faça **no máximo 1 retry** com novo token + nova prova DPoP + nova assinatura RFC 9421 (reusando \`Idempotency-Key\` se houver). **Nunca** tente renovar/repetir em \`error="invalid_dpop_proof"\` nem em \`error="invalid_request"\` (assinatura RFC 9421 inválida).
  2. **Normalização de \`htu\`:** normalize esquema e host em minúsculas e remova porta padrão (\`:443\`/\`:80\`) ao montar \`htu\` para a prova DPoP (no exemplo, \`req.URL.Scheme + "://" + req.URL.Host\` assume URL já normalizada).
  3. **Limites de taxa e falhas transitórias:** em \`429 rate_limited\`, respeite o cabeçalho \`Retry-After\` (segundos) antes de retentar; em \`503 temporarily_unavailable\` (prazo de 20 s ou persistência indisponível), aplique backoff exponencial com limite de tentativas.`,

		sharedErrorMatrix('service-account'),

		`### Códigos de erro RFC 9457 da API de gerenciamento

Formato: \`{"type": "https://identra.dev/problems/<codigo>", "title": "...", "status": ..., "detail": "...", "instance": "..."}\`.

| Status | Código (\`type\`) | Causa |
|---|---|---|
| \`400\` | \`invalid_request\`, \`validation_error\`, \`invalid_id\`, \`weak_password\`, \`invalid_subtitle\` | Parâmetro, paginação (\`limit\` fora de \`1..100\`), corpo ou atributo inválido |
| \`401\` | \`unauthorized\` | Token inválido/expirado, prova DPoP inválida, assinatura RFC 9421 inválida ou conta de serviço desativada (veja \`detail\`) |
| \`403\` | \`insufficient_scope\` / \`forbidden\` | Permissão \`identra:*\` ausente/revogada ou operação proibida a contas de serviço |
| \`404\` | \`not_found\` / \`avatar_not_found\` | Recurso inexistente neste domínio ou usuário sem foto de perfil |
| \`409\` | \`duplicate_attribute\` / \`idempotency_conflict\` / \`user_disabled\` | Valor único duplicado, reuso de \`Idempotency-Key\` com outro conteúdo ou conta desabilitada |
| \`412\` | \`version_conflict\` / \`client_conflict\` / \`schema_not_published\` / \`email_lookup_unavailable\` | \`If-Match\` desatualizado, \`client_id\` já existente ou pré-condição do domínio não atendida |
| \`413\` | \`request_too_large\` | Corpo acima de 1 MiB |
| \`422\` | \`no_email_address\` | Usuário sem e-mail ao chamar \`send-invite\` |
| \`428\` | \`version_required\` | \`If-Match\` obrigatório ausente |
| \`429\` | \`rate_limited\` | Limite de taxa (\`mgmt.read\` ou \`mgmt.write\`); aguarde \`Retry-After\` segundos |
| \`503\` | \`temporarily_unavailable\` | Prazo de 20 s excedido ou persistência indisponível (nada gravado para idempotência) |

### Diagnóstico rápido de \`401 unauthorized\` na assinatura RFC 9421
- Confira todos os componentes obrigatórios na ordem exata coberta em \`Signature-Input\` e no *signature base* (\`@query\` deve ser \`?\` quando vazio; \`@authority\` em minúsculas mantendo porta não padrão).
- Confira \`alg="ecdsa-p256-sha256"\`, \`tag="identra-management"\`, \`expires - created <= 60\`, \`keyid\` registrado como \`http_signature\` (não \`client_auth\`) e \`Content-Digest\` calculado sobre os bytes exatos enviados sem \`Content-Encoding\`.`,

		`## 5. Referência das operações da API de gerenciamento

Gerada automaticamente a partir de \`api/management-openapi.yaml\` (fonte única de verdade). Base URL: \`{emissor}/api/v1\`.

${managementApiMarkdown()}`,

		`## 6. Testes e critérios de aceite

Crie testes automatizados offline (com servidor HTTP mockado simulando discovery, \`/token\` com \`use_dpop_nonce\` e \`{emissor}/api/v1\`) validando assinatura, provas e tratamento de erros.

### Checklist de validação (critérios de aceite)

- [ ] Três chaves P-256 distintas configuradas e validadas (\`client_auth\`, \`http_signature\` e \`dpop\` efêmera); chaves privadas nunca versionadas nem logadas.
- [ ] Discovery validado com \`doc.issuer === IDENTRA_ISSUER\`; cliente HTTP configurado para não seguir redirecionamentos com credenciais.
- [ ] Asserção \`private_key_jwt\` usa \`ES256\`, \`typ: "client-authentication+jwt"\`, \`kid\` de \`client_auth\`, \`iss = sub = client_id\`, \`aud = emissor\`, validade <= 60 s e \`jti\` único por tentativa.
- [ ] Obtenção de token trata \`400 use_dpop_nonce\` + \`DPoP-Nonce\` regenerando **nova asserção e nova prova DPoP**, e reutiliza o token em cache renovando antes de expirar.
- [ ] Toda chamada à API de gerenciamento envia \`Authorization: DPoP\`, prova DPoP nova com \`ath\` e assinatura RFC 9421 (\`ecdsa-p256-sha256\`, \`tag="identra-management"\`, \`nonce\` único, \`expires - created <= 60s\`).
- [ ] Rotas com corpo enviam e cobrem \`content-type\` + \`content-digest\` (sem \`Content-Encoding\`); rotas sem corpo nunca enviam corpo nem \`Content-Digest\`.
- [ ] \`POST /users\` e \`POST /clients\` enviam e cobrem \`Idempotency-Key\` (reutilizada em retentativas da mesma operação com novos \`jti\`/\`nonce\`).
- [ ] \`DELETE /users/{user_id}\`, \`DELETE /clients/{client_id}\` e \`POST /clients/{client_id}/disable\` enviam e cobrem \`If-Match\` com a versão (\`ETag\`) atual; \`PATCH\` envia \`If-Match\` (preferível) ou \`version\`.
- [ ] Erros \`401\`, \`403\`, \`409\`, \`412\`, \`428\`, \`429 Retry-After\` e \`503\` tratados adequadamente; query strings com e-mail não vazam em logs.
- [ ] Build, lint e testes automatizados do projeto executados e passando.`,

		finalReportSection('service-account'),
	].join('\n\n---\n\n');
}
