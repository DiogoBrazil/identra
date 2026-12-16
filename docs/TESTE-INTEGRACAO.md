# Teste de integração: Identra + api-to-test

Este roteiro mostra, passo a passo, como configurar o Identra e o
[api-to-test](../../api-to-test) para testar a integração completa no seu computador:

1. o usuário entra no **portal** (a SPA em `api-to-test/web`) com login pelo Identra;
2. o portal chama a **API Go** do api-to-test com o token do usuário (DPoP);
3. a API Go chama a **API de gerenciamento do Identra** com a própria identidade (conta de
   serviço) para ler nome e e-mail dos usuários.

Por isso são necessários **dois clients** no Identra:

| Client | Tipo | Quem usa | Para quê |
|---|---|---|---|
| `dr-familia-portal-web` | Público | O portal (navegador) | Login do usuário |
| `dr-familia-api` | Confidencial, com conta de serviço | A API Go | Ler usuários no Identra |

> Não existem mais segredo de client, Basic nem Bearer. O portal prova a posse de uma chave
> criada no próprio navegador (DPoP). A API Go se autentica com duas chaves privadas suas; você
> cadastra no Identra só as **chaves públicas** correspondentes.

## Valores usados neste roteiro

Os valores abaixo aparecem em mais de um lugar e **precisam ser idênticos** onde indicado.
Se mudar algum, mude em todos os lugares da coluna "Onde aparece".

| Valor | Onde aparece |
|---|---|
| Realm `dr-familia` | Identra (slug do realm) · `.env` da API (`IDENTRA_REALM`) · `web` (`VITE_IDENTRA_AUTHORITY`) |
| Audiência `dr-familia` | Identra (client público, *Audiências adicionais*) · `.env` da API (`IDENTRA_AUDIENCE`) |
| `dr-familia-portal-web` | Identra (client_id do client público) · `.env` da API (`IDENTRA_ALLOWED_CLIENT_IDS`) · `web` (`VITE_IDENTRA_CLIENT_ID`) |
| `dr-familia-api` | Identra (client_id do client confidencial) · `.env` da API (`IDENTRA_CLIENT_ID`) |
| `api-auth-1` | Identra (*Key ID* da chave `client_auth`) · `.env` da API (`IDENTRA_CLIENT_AUTH_KID`) |
| `api-http-1` | Identra (*Key ID* da chave `http_signature`) · `.env` da API (`IDENTRA_CLIENT_HTTP_SIGNATURE_KID`) |
| `https://localhost:5173` | Identra (URIs e CORS do client público) · `.env` da API (`API_CORS_ALLOWED_ORIGINS`) |
| `http://localhost:28080` | Endereço do Identra em desenvolvimento · `.env` da API (`IDENTRA_BASE_URL`) · `web` (`VITE_IDENTRA_AUTHORITY`) |
| Atributos `full_name` e `email` | Identra (esquema do realm) · `.env` da API (`IDENTRA_NAME_ATTRIBUTE`, `IDENTRA_EMAIL_ATTRIBUTE`) |

Os valores do `web` já são o padrão do portal; só é preciso criar `web/.env` se você mudar algum.

## Pré-requisitos

- Identra de desenvolvimento no ar (`make up` no repositório do Identra). Confira com
  `curl http://localhost:28080/readyz`, que deve responder `200`.
- Acesso ao console em `http://localhost:28080/admin/` como **administrador global**: o
  `ADMIN_EMAIL`/`ADMIN_PASSWORD` do `.env` do Identra. Um administrador de realm só gerencia
  chaves de clients se um administrador global lhe der essa delegação.
- Go, Node (para o portal), `openssl` e `curl`.

---

## 1. Configurações do Identra

Tudo nesta seção é feito no console, `http://localhost:28080/admin/`.

### 1.1 Realm, esquema e usuário de teste

1. **Realm.** Em *Realms*, use **Novo realm** com **Slug do realm** `dr-familia` (ou selecione o
   realm, se ele já existe).
2. **Esquema.** Em *Esquema de usuários*, confira se a versão publicada tem dois atributos com
   estes **Identificadores técnicos**:
   - `full_name` (texto): nome exibido na listagem;
   - `email` (e-mail).

   Se usar outros identificadores, ajuste `IDENTRA_NAME_ATTRIBUTE` e `IDENTRA_EMAIL_ATTRIBUTE` no
   `.env` da API (seção 2.1). Depois de criar ou alterar atributos, **publique** o esquema:
   enquanto ele estiver como *Rascunho*, as mudanças não valem.
3. **Claims padrão (para o portal mostrar o nome).** Em *Realms → Editar realm → Claims padrão
   OIDC*, escolha **Personalizado** e associe a claim `name` ao atributo `full_name` (e `email` a
   `email`). No modo *Automático*, só atributos com o mesmo nome da claim são usados, e
   `full_name` não alimenta `name`. Sem esse passo tudo funciona, mas a saudação do portal mostra
   o identificador interno do usuário (`sub`) no lugar do nome.
4. **Usuário de teste.** Em *Usuários → Novo usuário*, crie um usuário com e-mail e senha. É com ele que você vai
   entrar no portal.

### 1.2 Client público: `dr-familia-portal-web` (login no portal)

Não depende de nenhum valor gerado antes: só de URLs fixas do portal.

**a) Criar o client.** Em *Clientes OIDC → Cadastrar cliente*:

| Campo | Valor |
|---|---|
| ID do cliente (client_id) | `dr-familia-portal-web` |
| Nome de exibição | `Portal Dr. Família` (livre) |
| Tipo de cliente | **Público (SPA ou aplicativo móvel)** |
| URIs de redirecionamento | `https://localhost:5173/callback` |
| Escopos permitidos | `openid profile email offline_access` |
| Exigir tela de consentimento | Livre (marcado mostra a tela de consentimento no primeiro login) |

**b) Completar a configuração.** Na lista de clients, clique em **Editar cliente** no
`dr-familia-portal-web`:

| Seção / campo | Valor | Por quê |
|---|---|---|
| URLs → Redirecionamento após login | `https://localhost:5173/callback` | Já vem do cadastro. Precisa ser `https`: o Identra recusa `http` para client público |
| URLs → Redirecionamento após logout | `https://localhost:5173/login` | Para o botão **Sair** voltar ao portal |
| URLs → Origens permitidas (CORS) | `https://localhost:5173` | O navegador chama o `/token` do Identra diretamente |
| Escopos e audiência → Escopos permitidos | `openid profile email offline_access` | `offline_access` habilita o refresh token |
| Escopos e audiência → Audiências adicionais | `dr-familia` | **Igual ao `IDENTRA_AUDIENCE`** da API. Sem isso a API recusa o token (401) |
| Tokens → Emitir refresh token | Marcado | Renovação automática da sessão no portal |
| Tokens → Formato do access token | **JWT** | A API valida localmente pelo JWKS (veja a nota sobre token opaco abaixo) |
| Claims → Incluir claims padrão no ID token | Marcado | O portal lê nome e e-mail do ID token para a saudação (depende do passo 3 da seção 1.1) |

Não há chave a cadastrar para este client: o portal cria a chave DPoP no próprio navegador a cada
login.

> **Token opaco (opcional).** Se escolher *Opaco*, a API passa a validar cada token por
> introspecção, autenticada como `dr-familia-api`. Nesse caso, use `dr-familia-api` como
> *Audiência adicional* no client público **e** como `IDENTRA_AUDIENCE` no `.env` da API: só o
> client emissor e os client_ids listados como audiência podem introspectar o token.

### 1.3 Client confidencial: `dr-familia-api` (conta de serviço da API)

Este client **depende de valores gerados antes**: as duas chaves públicas da API. Por isso a
ordem importa.

**a) Gerar as chaves (no api-to-test).** Antes de abrir o console:

```bash
cd ~/DEV/api-to-test
make env    # cria o .env a partir do .env.example (não sobrescreve um .env existente)
make keys   # gera secrets/client_auth.pem e secrets/http_signature.pem e mostra as JWKs públicas
```

A saída de `make keys` é parecida com esta (os valores de `x` e `y` serão outros):

```text
Finalidade: client_auth   Key ID (kid): api-auth-1   Chave privada: ./secrets/client_auth.pem (gerada agora)
{"kty":"EC","crv":"P-256","x":"2UCeKzF-...","y":"vDtMBoUP..."}

Finalidade: http_signature   Key ID (kid): api-http-1   Chave privada: ./secrets/http_signature.pem (gerada agora)
{"kty":"EC","crv":"P-256","x":"JS73nc_V...","y":"WyepTnZ9..."}
```

- As **chaves privadas** ficam em `api-to-test/secrets/` (fora do Git, permissão `600`) e nunca
  vão para o Identra.
- As linhas `{"kty":"EC",...}` são as **JWKs públicas**: é isso que você cola no console.
- Os caminhos e os KIDs vêm do `.env` (`IDENTRA_CLIENT_*_KEY_FILE` e `IDENTRA_CLIENT_*_KID`). Se
  mudar um KID no `.env`, rode `make keys` de novo para ver o valor a cadastrar. O comando não
  sobrescreve chaves existentes.
- Se o seu `.env` é antigo e aponta para `/run/secrets/...`, troque os dois caminhos para
  `./secrets/client_auth.pem` e `./secrets/http_signature.pem`, ou gere as chaves no caminho que
  preferir. Linhas antigas como `IDENTRA_CLIENT_SECRET` podem ser apagadas: não são mais lidas.

**b) Criar o client.** Em *Clientes OIDC → Cadastrar cliente*:

| Campo | Valor |
|---|---|
| ID do cliente (client_id) | `dr-familia-api` (**igual ao `IDENTRA_CLIENT_ID`**) |
| Nome de exibição | `API Dr. Família` (livre) |
| Tipo de cliente | **Confidencial (backend)** |
| URIs de redirecionamento | Deixe vazio: a conta de serviço não faz login de usuário |
| Escopos permitidos | Mantenha o padrão |
| Conta de serviço | **Marcado** |
| Permissões | Somente **Ler usuários** (`identra:users:read`) |

Se o client já existe, confira esses itens em **Editar cliente → Conta de serviço (máquina a
máquina)**: *Habilitar conta de serviço* marcado e apenas *Ler usuários*.

**c) Cadastrar as duas chaves públicas.** Na lista de clients, clique em **Gerenciar chaves
públicas** no `dr-familia-api` e cadastre **duas** chaves, uma de cada vez:

| Campo | 1ª chave | 2ª chave |
|---|---|---|
| Finalidade | `client_auth (private_key_jwt)` | `http_signature` |
| Key ID (kid) | `api-auth-1` (**igual ao `IDENTRA_CLIENT_AUTH_KID`**) | `api-http-1` (**igual ao `IDENTRA_CLIENT_HTTP_SIGNATURE_KID`**) |
| JWK Pública | A linha JSON da `client_auth` mostrada por `make keys` | A linha JSON da `http_signature` mostrada por `make keys` |
| Descrição | Livre (opcional) | Livre (opcional) |
| Válida a partir de / Expira em | Vazios (vale imediatamente, sem expiração) | Vazios |

Clique em **Cadastrar chave pública** após preencher cada uma. Ao final, *Chaves cadastradas*
deve mostrar as duas, ativas.

Cuidados:

- Cada JWK tem que ir com a **finalidade certa**. Trocar as duas faz a API receber `401` do
  Identra (aparece como `502` no portal).
- As duas chaves precisam ser **diferentes**. O Identra recusa a mesma chave para as duas
  finalidades e recusa uma chave já usada por outro client do realm.
- O *Key ID* aceita letras, números, `.`, `_` e `-` (até 128 caracteres). Ele é só um nome: o que
  importa é ser o mesmo no Identra e no `.env`.
- Para trocar uma chave, cadastre a nova com outro KID, atualize o `.env` e só então revogue a
  antiga.

---

## 2. Configurações do api-to-test

### 2.1 `.env` da API

O `make env` (seção 1.3) já criou o `.env` com os valores deste roteiro. Confira:

| Variável | Valor | Deve ser igual a |
|---|---|---|
| `API_PORT` | `8080` | Porta em `API_PUBLIC_BASE_URL` e `VITE_API_BASE_URL` |
| `API_PUBLIC_BASE_URL` | `http://localhost:8080` | O endereço que o portal usa para chamar a API. As provas DPoP são conferidas contra ele |
| `API_CORS_ALLOWED_ORIGINS` | `https://localhost:5173` | O endereço do portal |
| `IDENTRA_BASE_URL` | `http://localhost:28080` | O endereço do Identra (sem `/realms/...`) |
| `IDENTRA_REALM` | `dr-familia` | Slug do realm (1.1) |
| `IDENTRA_AUDIENCE` | `dr-familia` | *Audiências adicionais* do client público (1.2) |
| `IDENTRA_ALLOWED_CLIENT_IDS` | `dr-familia-portal-web` | client_id do client público (1.2) |
| `IDENTRA_CLIENT_ID` | `dr-familia-api` | client_id do client confidencial (1.3) |
| `IDENTRA_CLIENT_AUTH_KEY_FILE` | `./secrets/client_auth.pem` | Arquivo gerado por `make keys` |
| `IDENTRA_CLIENT_AUTH_KID` | `api-auth-1` | *Key ID* da chave `client_auth` (1.3 c) |
| `IDENTRA_CLIENT_HTTP_SIGNATURE_KEY_FILE` | `./secrets/http_signature.pem` | Arquivo gerado por `make keys` |
| `IDENTRA_CLIENT_HTTP_SIGNATURE_KID` | `api-http-1` | *Key ID* da chave `http_signature` (1.3 c) |
| `IDENTRA_NAME_ATTRIBUTE` | `full_name` | Identificador técnico do atributo de nome (1.1) |
| `IDENTRA_EMAIL_ATTRIBUTE` | `email` | Identificador técnico do atributo de e-mail (1.1) |

`IDENTRA_ISSUER` e `SSL_CERT_FILE` ficam vazios neste roteiro. Não comite o `.env` nem a pasta
`secrets/`; os dois já estão no `.gitignore`.

### 2.2 Portal (`web/`)

Sem `web/.env`, o portal usa os padrões deste roteiro:

| Variável | Padrão | Deve ser igual a |
|---|---|---|
| `VITE_IDENTRA_AUTHORITY` | `http://localhost:28080/realms/dr-familia` | `IDENTRA_BASE_URL` + `/realms/` + realm |
| `VITE_IDENTRA_CLIENT_ID` | `dr-familia-portal-web` | client_id do client público (1.2) |
| `VITE_IDENTRA_SCOPE` | `openid profile email offline_access` | Contido nos *Escopos permitidos* do client público |
| `VITE_API_BASE_URL` | `http://localhost:8080` | `API_PUBLIC_BASE_URL` |

Só crie `web/.env` (copiando `web/.env.example`) se mudar algum desses valores. A porta `5173` é
fixa, porque a redirect URI cadastrada precisa ser exata.

### 2.3 Subir a API e o portal

```bash
cd ~/DEV/api-to-test
make identra-check   # "Identra: OK" e "Realm dr-familia: OK"
make run             # terminal 1: API em http://localhost:8080
```

A API só sobe se conseguir ler o discovery do realm, o JWKS e as duas chaves privadas. Se algo
estiver errado, ela para com a mensagem do problema.

```bash
make web-install     # só na primeira vez
make web-dev         # terminal 2: portal em https://localhost:5173
```

O portal usa um certificado autoassinado: na primeira vez, abra `https://localhost:5173` e aceite
o aviso do navegador.

---

## 3. Testar

1. Abra `https://localhost:5173` e clique em **Fazer login com Identra**.
2. Na página do Identra, entre com o usuário de teste (1.1). Se o consentimento estiver ligado,
   autorize.
3. Você volta ao portal em `/home`.
4. Clique em **Criar usuário local**: a API grava o seu usuário no SQLite dela (`201`; se ele já
   existir, `409`).
5. Clique em **Listar usuários locais**: a lista mostra nome e e-mail. Esses dados vêm do Identra
   pela conta de serviço `dr-familia-api`, então este passo também valida as duas chaves.
6. Clique em **Sair**: o Identra pede confirmação e volta para `https://localhost:5173/login`.

O que acontece por trás:

- cada chamada do portal à API leva `Authorization: DPoP <token>` e uma prova DPoP nova;
- a API valida o token pelo JWKS do realm e confere audiência, `client_id`, a prova e o vínculo
  com a chave do navegador;
- na listagem, a API obtém um token próprio por `client_credentials` com `private_key_jwt`
  (chave `client_auth`) e DPoP, e assina cada chamada de gestão com HTTP Message Signatures
  (chave `http_signature`).

## 4. Problemas comuns

| Sintoma | Causa provável | Onde corrigir |
|---|---|---|
| `make identra-check`: "Realm ... não encontrado" | `IDENTRA_REALM` diferente do slug, ou realm desativado | `.env` (2.1) ou realm (1.1) |
| Erro do Identra ao clicar em login | Redirect URI não cadastrada ou com `http` | Client público, *Redirecionamento após login* (1.2) |
| "Não foi possível concluir o login" (erro de rede) | `https://localhost:5173` fora das *Origens permitidas (CORS)* | Client público (1.2) |
| O portal perde a sessão poucos minutos após o login (sem renovação) | `offline_access` fora dos *Escopos permitidos* ou *Emitir refresh token* desmarcado | Client público (1.2) |
| "Não foi possível falar com a API" | API parada ou `API_CORS_ALLOWED_ORIGINS` sem `https://localhost:5173` | `.env` (2.1) |
| `401` logo após o login | `IDENTRA_AUDIENCE` diferente da *Audiência adicional*, ou `IDENTRA_ALLOWED_CLIENT_IDS` sem o client público | Client público (1.2) e `.env` (2.1) |
| `401` com `DPoP htu mismatch` no log da API | `API_PUBLIC_BASE_URL` diferente do endereço que o portal usa (`VITE_API_BASE_URL`) | `.env` (2.1) ou `web/.env` (2.2) |
| Listagem com `502` | O Identra recusou a conta de serviço: conta de serviço desabilitada, sem *Ler usuários*, KID diferente, JWK cadastrada na finalidade errada ou chave revogada | Client confidencial (1.3) e `.env` (2.1). O log da API e a *Auditoria* do Identra mostram o motivo |
| Listagem sem nome ou e-mail | `IDENTRA_NAME_ATTRIBUTE`/`IDENTRA_EMAIL_ATTRIBUTE` diferentes do esquema, ou esquema não publicado | Esquema (1.1) e `.env` (2.1) |
| A API não sobe: erro ao ler a chave | Caminho errado em `IDENTRA_CLIENT_*_KEY_FILE` ou arquivo não gerado | Rode `make keys` e confira o `.env` |
| Saudação "Olá, 01a2…" (identificador no lugar do nome) | Claim `name` não mapeada no realm ou *Incluir claims padrão no ID token* desmarcado. A listagem mostra o nome mesmo assim, porque a API o lê pela gestão | Realm (1.1, passo 3) e client público (1.2). Saia e entre de novo para receber um ID token novo |
| *Sair* dá erro no Identra | `https://localhost:5173/login` fora de *Redirecionamento após logout* | Client público (1.2) |

## 5. Resultados esperados e casos negativos

| Cenário | Resultado esperado |
|---|---|
| Token de usuário válido, audiência e client permitidos | Criação/listagem local autorizada |
| `Bearer`, proof ausente/reutilizada, `ath` ou `cnf.jkt` incorretos | `401`; não acessar o recurso |
| Token opaco ativo sem expiração ou sem vínculo DPoP | Rejeitado |
| Client M2M sem permissão `identra:users:read` ou com chave errada/revogada | Erro de acesso ao provedor (`502`); sem perfil |
| M2M sem HTTP Message Signature, digest incorreto ou assinatura repetida | Rejeitado pela API de gestão |
| Administrador de realm sem delegação lista ou altera chaves | `403`, evento de auditoria |
| Conta de serviço tenta gerenciar chaves | Negado pelo backend |
| Criação de usuário com e-mail já existente (`POST /api/v1/users` na gestão) | `409`; nada registrado na idempotência; nova tentativa com a mesma chave reexecuta |
| Mesma requisição assinada reenviada (mesma ou outra instância) | `401` |

As escritas de gestão devem usar fixtures isoladas e identidade M2M com apenas a permissão
necessária. O alvo `make test-integration` (`scripts/test-integration.sh`) sobe um container
efêmero do PostgreSQL 19 (incluindo um banco dedicado `identra_rotation`) e executa as suítes
de integração, entre elas `tests/integration/management_api_test.go` (assinatura, digest,
idempotência, conflitos e mutações), `tests/integration/ratelimit_postgres_test.go` (GCRA
compartilhado, reembolso e fail-closed), `tests/integration/offline_rotation_test.go` (rotação
offline da `MASTER_KEY`) e `tests/integration/notification_outbox_test.go` (leases do outbox). A
criação pelo client Go (`identra:users:write`, client separado) é executada contra a instância
real na qualificação M2M (seção 6).

Limitações deste roteiro local: uma instância do Identra, sem proxy. A seção 6 cobre duas
instâncias, proxy TLS e réplica entre instâncias. Fuzzing, `govulncheck` e medição de capacidade
fazem parte da validação do repositório (`docs/audits/relatorio-correcoes-auditoria.md`).

## 6. Topologia com proxy reverso e TLS (Caddy, duas instâncias)

Pré-requisitos: Docker, Go (toolchain fixada) e, para o navegador, Node com `playwright-core` e um Chromium.

```bash
cd ~/DEV/identra
make topology-up        # Caddy 2.11.4 (CA local) + identra-1/identra-2 (HTTPS verificado) + PostgreSQL 19
make topology-test      # provisiona realm/clients/chaves/usuário pela API admin via Caddy e roda tests/topology
                        # (TOPOLOGY_FAILOVER=1 também para uma instância e verifica o failover)

# api-to-test na topologia
(cd ../api-to-test && CGO_ENABLED=0 go build -trimpath -o ../identra/deploy/caddy/out/api ./cmd/api)
(cd ../api-to-test/web && set -a && . ../../identra/deploy/caddy/out/portal.env && set +a && \
  npx vite build --outDir ../../identra/deploy/caddy/out/portal --emptyOutDir)
make topology-app

# navegador real confiando apenas na CA do Caddy (NSS temporário, sem --ignore-certificate-errors)
make topology-browser PLAYWRIGHT_CORE=/caminho/node_modules/playwright-core CHROMIUM=/caminho/chrome [WAIT_REFRESH=1]

# qualificação M2M do api-to-test pelo proxy (leitura, escrita idempotente, réplica, carga)
(cd ../api-to-test && CGO_ENABLED=0 go test -c -o /tmp/live.test ./internal/adapters/identra/)
docker run --rm --network identra-topology_edge --env-file deploy/caddy/out/live.env \
  -e SSL_CERT_FILE=$PWD/deploy/caddy/out/caddy-root.crt -v $PWD/deploy/caddy/out:$PWD/deploy/caddy/out:ro \
  -v /tmp/live.test:/live.test:ro gcr.io/distroless/static-debian12:nonroot /live.test -test.v \
  -test.run TestLiveManagementQualification   # + -e IDENTRA_LIVE_DURATION=10m -e IDENTRA_LIVE_RATE=12 para carga sustentada

# teste de carga e validação de rate limiting com Grafana k6 (usando o realm provisionado)
k6 run --insecure-skip-tls-verify \
  -e BASE_URL=https://sso.identra.test:8443 \
  -e REALM=<slug-do-realm-provisionado> \
  tests/load/ratelimit.js

make topology-down      # remove containers e volumes (somente dados de teste)
```

| Verificação | Onde |
|---|---|
| TLS cliente → Caddy verificado só com a CA exportada; sem ela, falha; probes internos (`/healthz`, `/readyz`, `/metrics`) bloqueados externamente com `404` | `tests/topology` (`tls_is_verified`), `deploy/caddy/Caddyfile`, navegador (`ERR_CERT_AUTHORITY_INVALID`) |
| TLS Caddy → Identra verificado (`tls_trust_pool`), limites de cabeçalho/timeouts (`max_header_size 16KiB`, `timeouts`) e backends sem porta publicada | `deploy/caddy/Caddyfile`, `deploy/caddy/compose.yml` |
| Separação admin/público com `Host` reescrito pelo Caddy | `hosts_and_discovery` |
| `client_credentials` com nonce, gestão assinada, idempotência, duplicidade `409` | `signed_management_requests` |
| Réplica idêntica recusada em qualquer instância | `replay_across_instances_is_rejected`, qualificação M2M |
| `X-Forwarded-*` forjado pelo cliente sem efeito | `client_forwarding_headers_are_ignored` |
| `//`, `%2F`, `%2e%2e`, `\`, `/./` → `400` | `ambiguous_paths_are_rejected` |
| Rate limiting compartilhado em PostgreSQL entre duas instâncias, isolamento NAT/CGNAT, isolamento entre realms/clients e recarga gradual Token Bucket | `rate_limiting_through_caddy_and_two_instances`, `tests/load/ratelimit.js` |
| Queda de uma instância sem reenvio de POST | `failover_without_resending` |
| Login, consentimento, code + DPoP + nonce, API com DPoP, refresh, logout | `tests/topology/browser-flow.cjs` |
