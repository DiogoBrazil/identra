# Teste manual: conta de serviço + api-to-test

Roteiro para testar de ponta a ponta:

1. Um usuário faz login no realm `dr-familia` pelo client `dr-familia-portal-web` (Insomnia).
2. A **api-to-test** valida o token do usuário.
3. A api-to-test chama a API de gerenciamento do Identra com a própria conta de serviço (`dr-familia-api`) para buscar nome e e-mail.

Referências:
- [ADR-0009](adr/0009-contas-de-servico-e-api-de-gerenciamento.md);
- [api/management-openapi.yaml](../api/management-openapi.yaml);
- a seção "Integrating an external API" de [docs/OPERATIONS.md](OPERATIONS.md).

---

## 0. Pré-requisitos

- **Identra rodando com o código novo.** O container `identra-app` já foi recompilado em 2026-12-10. Se o código mudar de novo:
  ```bash
  cd ~/DEV/identra && docker compose up -d --build identra
  curl -s http://localhost:28080/readyz        # {"status":"ready"}
  ```
- **Discovery do realm.** Precisa anunciar `client_credentials`:
  ```bash
  curl -s http://localhost:28080/realms/dr-familia/.well-known/openid-configuration | python3 -m json.tool | grep -A3 grant_types
  ```
- **Ferramentas:** Go instalado para rodar a api-to-test, e Insomnia.

---

## 1. Console admin (`http://localhost:28080/admin/`)

Entre como administrador, com MFA se estiver ativo, e selecione o realm **dr-familia**.

### 1.1 Esquema do realm

Confira se o esquema publicado tem os atributos **`full_name`** e **`email`**. A api-to-test usa esses nomes. Se forem outros, ajuste `IDENTRA_NAME_ATTRIBUTE` / `IDENTRA_EMAIL_ATTRIBUTE` no `.env` dela (passo 2).

### 1.2 Client de login: `dr-familia-portal-web` (público)

Em **Clientes OAuth 2.0 / OIDC**, clique em **Editar cliente** no `dr-familia-portal-web` e confira:

| Campo | Valor |
|---|---|
| Redirecionamento após login | `https://127.0.0.1:8765/callback` |
| Audiências adicionais | `dr-familia` (é o `IDENTRA_AUDIENCE` da api-to-test) |
| Escopos permitidos | `openid profile email` |
| **Exigir consentimento do usuário** | **desmarcado**. Hoje está marcado, e o passo 3 do login no Insomnia para nele. |
| Formato do access token | JWT |

Salve.

### 1.3 Client da API: `dr-familia-api` (confidencial, conta de serviço)

Clique em **Cadastrar cliente** e preencha:

| Campo | Valor |
|---|---|
| ID do cliente | `dr-familia-api` |
| Nome de exibição | `API de teste` |
| Tipo de cliente | **Confidencial (backend)** |
| URIs de redirecionamento | deixe vazio (fica opcional ao marcar a conta de serviço) |
| Conta de serviço | **marcada**, com a permissão **Ler usuários** (`identra:users:read`) e nenhuma outra |

Cadastre. **O segredo aparece uma única vez**: copie-o para usar no passo 2.

Se perder o segredo, use **Rotacionar segredo** no client.

Na lista, o client deve aparecer com o selo **Conta de serviço**. O ícone de integração mostra a URL da API de gerenciamento e um exemplo de `curl`.

### 1.4 (Opcional) Testar a conta de serviço direto com curl

```bash
read -rs SECRET   # cole o segredo do dr-familia-api e tecle Enter (não fica no histórico)
B=http://localhost:28080/realms/dr-familia

# Token de máquina (client_credentials, segredo via HTTP Basic)
TOKEN=$(curl -s -u "dr-familia-api:$SECRET" -d grant_type=client_credentials $B/token \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

# Conteúdo do token: aud = .../realms/dr-familia/api/v1, scope = identra:users:read
python3 -c 'import sys,json,base64; p=sys.argv[1].split(".")[1]; print(json.dumps(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4))),indent=2))' "$TOKEN"

curl -s -H "Authorization: Bearer $TOKEN" $B/api/v1/users | python3 -m json.tool    # 200: usuários do realm
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" $B/api/v1/clients   # 403: sem identra:clients:read
curl -s -o /dev/null -w '%{http_code}\n' $B/api/v1/users                                       # 401: sem token
```

---

## 2. api-to-test (`~/DEV/api-to-test`)

O `.env` já está preenchido para o realm `dr-familia`. Falta só o segredo:

```dotenv
IDENTRA_CLIENT_SECRET=<segredo do dr-familia-api>
# ou, preferível: IDENTRA_CLIENT_SECRET_FILE=/caminho/para/arquivo-com-o-segredo
```

Confira também as outras variáveis:

| Variável | Valor |
|---|---|
| `IDENTRA_REALM` | `dr-familia` |
| `IDENTRA_AUDIENCE` | `dr-familia` |
| `IDENTRA_ALLOWED_CLIENT_IDS` | `dr-familia-portal-web` |
| `IDENTRA_CLIENT_ID` | `dr-familia-api` |
| `IDENTRA_NAME_ATTRIBUTE` | `full_name` |
| `IDENTRA_EMAIL_ATTRIBUTE` | `email` |

Suba a API:

```bash
cd ~/DEV/api-to-test
make test            # testes unitários (opcional)
make identra-check   # Identra e realm no ar
make run             # http://localhost:8080
```

No log deve aparecer `identra integration ready` com `issuer`, `audience`, `service_account` e `token_endpoint`. Se o discovery ou o JWKS falharem, a API não sobe.

---

## 3. Insomnia

1. Importe os dois arquivos de `~/DEV/api-to-test/docs/insomia/`.
2. Selecione o environment global **test-identra-sso-envs**. `REALM` e `CLIENT_ID` já estão como `dr-familia` e `dr-familia-portal-web`. Preencha **`USERNAME_IDENTRA`** e **`PASSWORD_IDENTRA`** com um usuário do realm `dr-familia`. O usuário precisa estar com o e-mail verificado e sem MFA.
3. Na pasta **Login Identra**, clique com o botão direito e escolha **Run**. Os 5 passos devem ficar verdes, e o `ACCESS_TOKEN` é salvo sozinho.
4. Em **API de teste**:
   - **Criar usuário** deve responder **201** com `id`, `identra_user_id` (= `sub` do token), `created_at` e `updated_at`.
   - Repetir **Criar usuário** deve responder **409**.
   - **Listar usuários** deve responder **200** com `items[]` contendo `name` e `email` vindos do Identra.

Para ter mais de um usuário na lista, troque `USERNAME_IDENTRA`/`PASSWORD_IDENTRA`, rode **Login Identra** de novo e **Criar usuário**.

---

## 3b. Navegador (`api-to-test/web`)

O mesmo teste por interface gráfica: um frontend React + Vite faz o login PKCE pela página do Identra e chama a api-to-test.

1. No client `dr-familia-portal-web`, **adicione** (mantendo a URI do Insomnia):
   - redirecionamento após login `https://localhost:5173/callback`;
   - URI após logout `https://localhost:5173/login`;
   - origem permitida (CORS) `https://localhost:5173`.
2. No `.env` da api-to-test: `API_CORS_ALLOWED_ORIGINS=https://localhost:5173`.
3. `make run` e, em outro terminal, `make web-install` (uma vez) e `make web-dev`.
4. Abra `https://localhost:5173`, clique em **Fazer login com Identra** e use os botões **Criar usuário local** (201, depois 409) e **Listar usuários locais**. **Sair** passa pela confirmação de logout do Identra.

O front roda em **https** (certificado autoassinado; aceite o aviso do navegador na primeira vez). Para client público, o `/authorize` recusa redirect `http` ("This client's redirect_uri is http and is not allowed"), embora o console aceite cadastrar `http://localhost`. Isso é uma divergência entre a validação do console (`client.ValidateRedirectURI`, que segue a RFC 8252) e o runtime (`ClientAdapter.DevMode()` sempre `false` na zitadel/oidc). Ela fica registrada aqui para correção.

Detalhes e problemas comuns: seção "Testando pelo navegador" do README da api-to-test.

---

## 4. Casos negativos (opcional)

| Ação | Esperado |
|---|---|
| Esperar o token expirar (5 min) e chamar a API de teste | 401 |
| Alterar um caractere do `ACCESS_TOKEN` | 401 |
| Desmarcar a conta de serviço ou a permissão **Ler usuários** do `dr-familia-api` e chamar **Listar usuários** | 502 `identity_provider_access_denied`, na hora, sem esperar o token de máquina expirar |
| Remarcar a permissão | **Listar usuários** volta a 200 |
| Excluir no console um usuário já cadastrado localmente | Ele aparece na lista com `name`/`email` `null` |
| `docker compose stop identra` e chamar **Listar usuários** | 503. Depois rode `docker compose start identra` |
| Token de outro client do realm, fora de `IDENTRA_ALLOWED_CLIENT_IDS` | 401 |
| Auditoria (console, realm `dr-familia`) | Escritas feitas pela API de gerenciamento aparecem com ator `client`, e recusas por permissão como `management.access_denied`. A api-to-test só lê, então não gera escritas. |

---

## 5. Problemas comuns

| Sintoma | Causa provável |
|---|---|
| Passo 3 do login: "O client exige consentimento" | **Exigir consentimento** ainda marcado no `dr-familia-portal-web` (1.2). |
| Passo 1: "Página de login não encontrada" | `REALM`, `CLIENT_ID` ou `REDIRECT_URI` diferente do cadastrado. |
| Passo 2: 429 | Limite de tentativas de login. Aguarde ~5 min. |
| Passo 2: pede MFA ou verificação de e-mail | O usuário precisa estar verificado e sem TOTP para o fluxo automatizado. |
| api-to-test não sobe: `IDENTRA_CLIENT_SECRET or IDENTRA_CLIENT_SECRET_FILE is required` | Segredo não preenchido no `.env`. |
| 401 na api-to-test logo após o login | `aud` do token sem `dr-familia`: confira as **Audiências adicionais** do `dr-familia-portal-web`. O log da api-to-test mostra o motivo (`rejected access token`). |
| 502 em **Listar usuários** | Segredo errado, client desativado, conta de serviço desmarcada ou sem **Ler usuários**. O log da api-to-test mostra a resposta do Identra. |
| `name` sempre `null` | `IDENTRA_NAME_ATTRIBUTE` diferente do atributo do esquema, ou atributo marcado como sensível (volta mascarado). |

---

## 6. Depois do teste

- A suíte de integração deixa realms de teste no banco de dev (`mgmt-*`, `code-tx-*` etc.). Eles podem ser ignorados ou removidos pelo console.
- Se o teste revelar alguma divergência, registre-a junto deste roteiro para ser corrigida.
