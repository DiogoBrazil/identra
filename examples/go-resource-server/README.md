# Servidor de recursos (API) em Go protegido pelo Identra

API de exemplo que aceita somente tokens de acesso emitidos pelo Identra e vinculados a DPoP.
Usa apenas a biblioteca padrão.

| Arquivo | Responsabilidade |
|---|---|
| `auth/jwks.go` | Discovery e cache das chaves públicas (JWKS), com recarga quando aparece um `kid` novo |
| `auth/validator.go` | Validação do token (`ES256`, `typ at+jwt`, `iss`, `aud`, `exp`/`nbf`, `client_id`, `cnf.jkt`) e da prova DPoP (`htm`, `htu`, `iat`, `ath`, `jti` de uso único) |
| `auth/middleware.go` | Middleware que coloca o usuário no contexto e responde 401/403 com `WWW-Authenticate: DPoP` |
| `main.go` | Rotas `GET /api/me` e `GET /api/orders` (exige o escopo `orders:read`) e CORS para a SPA |

## Configuração

```sh
cp .env.example .env
go run .                 # http://localhost:8090
```

| Variável | Origem | Obrigatória |
|---|---|---|
| `IDENTRA_ISSUER` | Emissor do domínio (tela **Integração OpenID Connect** da aplicação) | Sim |
| `API_AUDIENCE` | Identificador desta API; deve constar em **Audiências adicionais** das aplicações que a chamam | Sim |
| `API_ALLOWED_CLIENTS` | `client_id` das aplicações aceitas, separados por espaço | Não |
| `API_PUBLIC_ORIGIN` | Origem pública desta API, como os clientes a chamam (usada para conferir o `htu`) | Sim |
| `API_CORS_ORIGINS` | Origens de navegador aceitas | Não |
| `API_ADDR` | Endereço de escuta HTTP (padrão `127.0.0.1:8090`) | Não |

Nada aqui é secreto: validar tokens exige apenas as chaves **públicas** do Identra.

## Testes

```sh
go test ./...            # offline: token válido e 15 casos de rejeição, replay e desafio 401/403
```

O fluxo real (SPA → Identra → esta API) é exercitado pelo teste de ponta a ponta da
[SPA](../spa-typescript/README.md#3-testes).

## Em produção

- Use um armazenamento **compartilhado** para os `jti` das provas (Redis, banco) quando houver
  mais de uma instância; o `MemoryReplayStore` é para uma instância só.
- `API_PUBLIC_ORIGIN` é a URL pública. Não monte o `htu` a partir de `Host` ou `X-Forwarded-*`.
- Se as aplicações usarem **Formato do token de acesso: opaco**, este validador não se aplica:
  consulte o endpoint de introspecção com uma aplicação confidencial que esteja na audiência do
  token (veja o portal, "Servidor de recursos").
