# Teste de integração: Identra + api-to-test

Este roteiro cobre o fluxo do usuário pela SPA, validação DPoP pela API Go e leitura M2M assinada no Identra. Basic, Bearer e segredos de client não existem mais; a coleção Insomnia antiga foi removida do api-to-test. Para a topologia representativa de produção (Caddy + duas instâncias + TLS verificado), veja a seção 5.

## Pré-requisitos

- Identra e PostgreSQL de desenvolvimento ativos; `GET /readyz` retorna `200`.
- `api-to-test` configurada com `.env.example`, chaves privadas P-256 distintas e KIDs cadastrados no client.
- Um client público para login e um client confidencial separado para M2M.
- Navegador com suporte a WebCrypto e acesso HTTPS à SPA.

## 1. Configuração no Identra

No console administrativo do realm:

1. Confirme que o esquema publicado contém `full_name` e `email`, ou ajuste `IDENTRA_NAME_ATTRIBUTE` e `IDENTRA_EMAIL_ATTRIBUTE`.
2. Configure o client público de login com Code + PKCE S256, redirect URI `https://localhost:5173/callback`, pós-logout `https://localhost:5173/login` e a audiência da API Go. DPoP é obrigatório; a chave de prova é criada pela SPA e vinculada durante a autorização.
3. Configure `dr-familia-api` como client confidencial com conta de serviço e somente `identra:users:read`.
4. Cadastre duas JWKs públicas P-256 diferentes para o client M2M:
   - finalidade `client_auth`, correspondente à chave `IDENTRA_CLIENT_AUTH_KEY_FILE`;
   - finalidade `http_signature`, correspondente à chave `IDENTRA_CLIENT_HTTP_SIGNATURE_KEY_FILE`.
5. Não reutilize qualquer dessas chaves para DPoP. A conta de serviço não tem autoridade para gerenciar clients ou credenciais.

Administradores globais gerenciam credenciais em qualquer realm. Administradores de realm precisam de delegação explícita; somente um administrador global pode concedê-la ou removê-la. Não há concessão automática para administradores atuais ou futuros.

## 2. Inicialização

Configure pelo menos:

```dotenv
IDENTRA_BASE_URL=http://localhost:28080
IDENTRA_REALM=dr-familia
IDENTRA_AUDIENCE=dr-familia
IDENTRA_ALLOWED_CLIENT_IDS=dr-familia-portal-web
IDENTRA_CLIENT_ID=dr-familia-api
IDENTRA_CLIENT_AUTH_KEY_FILE=/path/to/api-auth.pem
IDENTRA_CLIENT_AUTH_KID=api-auth-1
IDENTRA_CLIENT_HTTP_SIGNATURE_KEY_FILE=/path/to/api-http.pem
IDENTRA_CLIENT_HTTP_SIGNATURE_KID=api-http-1
API_PUBLIC_BASE_URL=http://localhost:8080
API_CORS_ALLOWED_ORIGINS=https://localhost:5173
```

Use `https` para qualquer ambiente fora de loopback. Não comite chaves privadas ou `.env`.

```bash
cd ~/DEV/api-to-test
make identra-check
make run
```

Em outro terminal:

```bash
make web-install
make web-dev
```

Abra `https://localhost:5173`, conclua o login e teste **Criar usuário local** e **Listar usuários locais**. Os requests devem usar `Authorization: DPoP` com uma proof nova; o backend valida o JWT por JWKS ou o token opaco por introspecção autenticada. Na leitura de perfil, a API obtém um token M2M com `private_key_jwt`, usa DPoP e assina o request de gestão com RFC 9421.

## 3. Resultados esperados e casos negativos

| Cenário | Resultado esperado |
|---|---|
| Token de usuário válido, audiência e client permitidos | Criação/listagem local autorizada |
| `Bearer`, proof ausente/reutilizada, `ath` ou `cnf.jkt` incorretos | `401`; não acessar o recurso |
| Token opaco ativo sem expiração ou sem vínculo DPoP | Rejeitado |
| Client M2M sem permissão `identra:users:read` ou com chave errada/revogada | Erro de acesso ao provedor; sem perfil |
| M2M sem HTTP Message Signature, digest incorreto ou assinatura repetida | Rejeitado pela API de gestão |
| Administrador de realm sem delegação lista ou altera chaves | `403`, evento de auditoria |
| Conta de serviço tenta gerenciar chaves | Negado pelo backend |

| Criação de usuário com e-mail já existente (`POST /api/v1/users` na gestão) | `409`; nada registrado na idempotência; nova tentativa com a mesma chave reexecuta |
| Mesma requisição assinada reenviada (mesma ou outra instância) | `401` |

As escritas de gestão devem usar fixtures isoladas e identidade M2M com apenas a permissão necessária. A suíte PostgreSQL `tests/integration/management_api_test.go` verifica assinatura, digest, idempotência, conflitos e mutações. A criação pelo client Go (`identra:users:write`, client separado) é executada contra a instância real na qualificação M2M (seção 5).

## 4. Limitações conhecidas do roteiro

- O roteiro local (seções 1–3) usa uma instância sem proxy. A seção 5 cobre duas instâncias, proxy TLS e réplica entre instâncias.
- Fuzzing, `govulncheck` e medição de capacidade fazem parte da validação do repositório (`docs/audits/relatorio-correcoes-auditoria.md`), não deste roteiro.

## 5. Topologia com proxy reverso e TLS (Caddy, duas instâncias)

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

make topology-down      # remove containers e volumes (somente dados de teste)
```

| Verificação | Onde |
|---|---|
| TLS cliente → Caddy verificado só com a CA exportada; sem ela, falha | `tests/topology` (`tls_is_verified`), navegador (`ERR_CERT_AUTHORITY_INVALID`) |
| TLS Caddy → Identra verificado (`tls_trust_pool`), backends sem porta publicada | `deploy/caddy/Caddyfile`, `compose.yml` |
| Separação admin/público com `Host` reescrito pelo Caddy | `hosts_and_discovery` |
| `client_credentials` com nonce, gestão assinada, idempotência, duplicidade `409` | `signed_management_requests` |
| Réplica idêntica recusada em qualquer instância | `replay_across_instances_is_rejected`, qualificação M2M |
| `X-Forwarded-*` forjado pelo cliente sem efeito | `client_forwarding_headers_are_ignored` |
| `//`, `%2F`, `%2e%2e`, `\`, `/./` → `400` | `ambiguous_paths_are_rejected` |
| Queda de uma instância sem reenvio de POST | `failover_without_resending` |
| Login, consentimento, code + DPoP + nonce, API com DPoP, refresh, logout | `tests/topology/browser-flow.cjs` |
