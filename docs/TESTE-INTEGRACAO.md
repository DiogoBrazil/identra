# Teste de integração: Identra + api-to-test

Este roteiro cobre o fluxo do usuário pela SPA, validação DPoP pela API Go e leitura M2M assinada no Identra. Não use os exemplos antigos de Basic/Bearer nem os requests Insomnia anteriores ao corte: eles não implementam os contratos atuais.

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

As escritas de gestão devem usar fixtures isoladas e identidade M2M com apenas a permissão necessária. A suíte PostgreSQL `tests/integration/management_api_test.go` verifica assinatura, digest, idempotência e mutações. O adaptador Go tem uma operação de criação explicitamente limitada ao escopo `identra:users:write`, coberta por verificador independente de teste; falta executá-la contra a instância Identra real com credenciais de escrita isoladas.

## 4. Limitações conhecidas do roteiro

- A coleção Insomnia histórica usa Bearer e não é compatível com a política atual.
- Este roteiro não substitui os testes com duas instâncias, proxy TLS, fuzzing, benchmarks e `govulncheck`.
- A escrita pelo client Go foi testada contra o verificador de protocolo de teste, não contra a instância real; não conceda `identra:users:write` à conta permanente de leitura para contornar isso.
