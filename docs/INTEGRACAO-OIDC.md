# Guia de integração de aplicações com o Identra

Este guia descreve o que uma aplicação precisa implementar para usar o Identra como provedor
OpenID Connect. O contrato normativo está no [ADR-0010](adr/0010-perfil-de-seguranca-de-clients.md);
a implantação atrás de proxy está no [ADR-0011](adr/0011-proxy-reverso-e-tls-do-backend.md) e em
[OPERATIONS.md §10](OPERATIONS.md#10-reverse-proxy-backend-tls-capacity-and-clocks). O
[api-to-test](../../api-to-test) é a aplicação de referência (SPA pública, API resource server e
conta de serviço M2M) validada contra a topologia com proxy.

> O Identra não aceita segredo de client, `client_secret_basic`, `client_secret_post` nem tokens
> Bearer. Uma biblioteca que só suporta esses mecanismos não é compatível.

## 1. Ponto de partida

- **Issuer:** `https://{host-público}/realms/{slug}`. Leia tudo de
  `{issuer}/.well-known/openid-configuration` (endpoints, `jwks_uri`,
  `dpop_signing_alg_values_supported`) e compare o `issuer` do documento, por igualdade exata de
  string, com o configurado.
- **Conexão:** sempre HTTPS, com o certificado verificado. Em ambientes com CA própria (por
  exemplo, a CA local do Caddy), adicione a CA ao repositório confiável do client
  (`SSL_CERT_FILE` em Go, banco NSS no Chromium/Firefox). Nunca desligue a verificação.
- **Relógio:** sincronize por NTP. Assertions, proofs e assinaturas toleram 5 s de desvio e
  vivem no máximo 60 s.

## 2. Escolha do tipo de client

| Aplicação | Tipo no Identra | Autenticação | Chaves que a aplicação mantém |
|---|---|---|---|
| SPA ou app mobile | Público | Nenhuma (PKCE) | Chave DPoP não exportável (WebCrypto ou keystore da plataforma) |
| Backend web, BFF | Confidencial | `private_key_jwt` | `client_auth` (cadastrada) e chave DPoP |
| Serviço que chama a gestão do Identra | Confidencial com conta de serviço | `private_key_jwt` | `client_auth` e `http_signature` (cadastradas) e chave DPoP efêmera |

As chaves são P-256 (ES256). As de `client_auth` e `http_signature` têm as JWKs públicas
cadastradas no console administrativo; as privadas ficam só com a aplicação. As três chaves são
distintas: o Identra recusa o mesmo material em duas finalidades.

## 3. Login do usuário (Authorization Code + PKCE + DPoP)

1. Gere ou carregue a chave DPoP e calcule `dpop_jkt`, o thumbprint RFC 7638 em base64url.
2. Redirecione para `/authorize` com:
   - `response_type=code`, `client_id`, `redirect_uri` exata e cadastrada, `scope` (inclua
     `offline_access` para obter refresh token);
   - `state` e `nonce`;
   - `code_challenge` com `code_challenge_method=S256`;
   - `dpop_jkt`.
3. O usuário faz login, MFA e consentimento nas páginas do Identra.
4. No retorno, troque o code no `/token` com `grant_type=authorization_code`, `code`,
   `redirect_uri`, `code_verifier` e o header `DPoP` (proof com `htm=POST` e `htu` igual à URL
   do `/token`, sem query). Um client confidencial envia também `client_assertion_type` e
   `client_assertion` (§5).
5. **Desafio de nonce:** se a resposta for `400` com `error=use_dpop_nonce` e header
   `DPoP-Nonce`, repita uma única vez com uma **proof nova** contendo `nonce`. Um client
   confidencial também gera uma **assertion nova**, porque o `jti` é de uso único. Guarde o
   nonce para as próximas chamadas ao mesmo AS e renove-o quando um novo desafio chegar.
6. A resposta traz `token_type=DPoP`. Valide o ID token: assinatura ES256 pelo JWKS, `iss`,
   `aud = client_id`, `nonce`, `exp`.

Para browsers, `oidc-client-ts` (verificada da `v3.1.0` à `v3.5.0`) com
`dpop: { bind_authorization_code: true, store: new IndexedDbDPoPStore() }` tem **compatibilidade
parcial**: cobre os passos 1–5 (PKCE, `dpop_jkt`, `DPoP-Nonce` e refresh), mas até a `v3.5.0`
exige `loadUserInfo: false` (o `UserInfoService` envia `Bearer`, issue `#2182`), normalização manual
de `htu`/`htm` antes de `userManager.dpopProof()` e validação complementar de assinatura `ES256` do
ID token via JWKS quando exigida. Para uma referência completa sem lacunas, veja
`examples/spa-typescript/` ou `oauth4webapi` + `jose`.
A origem da SPA precisa estar em **Origens permitidas (CORS)** do client. O Identra expõe
`DPoP-Nonce` e `WWW-Authenticate` ao JavaScript.

> **Vínculo de navegador (`identra_login_binding`):** ao iniciar `/authorize`, o Identra grava um
> cookie `HttpOnly` chamado `identra_login_binding` (`Path=/realms/{slug}`, `SameSite=Lax`,
> validade de 10 minutos) e persiste apenas seu hash SHA-256 na requisição pendente. O usuário
> precisa concluir login, MFA e consentimento no **mesmo navegador com cookies habilitados**; caso
> contrário, o fluxo é recusado para impedir injeção de código de autorização e login CSRF.

## 4. Renovação (refresh)

- **Público:** `grant_type=refresh_token` com proof **da mesma chave** usada na emissão. Perder a
  chave exige um novo login. Os refresh tokens são rotacionados, e a reutilização de um token já
  usado revoga a família.
- **Confidencial:** assertion nova e proof nova. A chave DPoP pode mudar na renovação.
- O desafio `use_dpop_nonce` também vale aqui.

## 5. Autenticação de client confidencial (`private_key_jwt`)

```text
header:  {"alg":"ES256","typ":"client-authentication+jwt","kid":"<kid client_auth>"}
payload: {"iss":"<client_id>","sub":"<client_id>","aud":"<issuer>",
          "iat":<agora>,"exp":<agora+≤60>,"jti":"<aleatório único>"}
```

- `aud` é **o issuer** do realm, como string única. A URL do `/token` não é aceita.
- Envie `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` e
  `client_assertion` no formulário, uma vez cada. Não envie `Authorization: Basic`.
- Cada requisição (`/token`, `/introspect`, `/revoke`, inclusive um retry) usa um `jti` novo.
- Bibliotecas que fixam `typ=JWT` ou usam o endpoint como `aud` precisam ser configuradas ou
  substituídas.

## 6. Chamando APIs (resource servers) com DPoP

Cada chamada leva:

```http
Authorization: DPoP <access_token>
DPoP: <proof nova: htm, htu (sem query), iat, jti, ath = base64url(SHA-256(access_token))>
```

O resource server deve:

1. validar o token: assinatura ES256 pelo JWKS (ou introspecção), `typ at+jwt`, `iss`, `aud`
   contendo o identificador da API, `exp` e `nbf`, `client_id` permitido; `auth_time`, quando a
   operação exige login recente (ausente em tokens de conta de serviço; a renovação mantém o valor);
2. exigir `cnf.jkt` e verificar a proof: assinatura, chave igual a `cnf.jkt`, `htm`, `htu`
   calculado a partir da **origem pública configurada da API** (nunca de `Host` ou
   `X-Forwarded-*`), `iat`, `ath` e `jti` não usado, num armazenamento compartilhado pelas
   réplicas;
3. recusar `Authorization: Bearer`, mesmo com token válido.

O cliente da API precisa listar o identificador da API em **Audiências adicionais**.

## 7. UserInfo, introspecção e revogação

| Endpoint | Quem chama | Como |
|---|---|---|
| `/userinfo` | Quem tem o token do usuário | `Authorization: DPoP` + proof com `ath`. Um token de conta de serviço não obtém perfil. |
| `/introspect` | Client confidencial emissor ou em `aud` | `private_key_jwt`. A resposta ativa inclui `cnf.jkt`; para tokens inativos ou fora da visibilidade, `{"active":false}`. |
| `/revoke` | O client do token | O confidencial usa `private_key_jwt`; o público se identifica por `client_id`. Não revoga tokens de outro client. |

## 8. Conta de serviço e API de gestão (M2M)

1. Peça ao administrador um client confidencial com **conta de serviço** e só as permissões
   necessárias (por exemplo `identra:users:read`), e cadastre as JWKs `client_auth` e
   `http_signature`.
2. Obtenha o token com `grant_type=client_credentials` (§5, com o nonce da §3). O token é DPoP,
   não tem refresh e é destinado a `{issuer}/api/v1`. Guarde-o em cache até perto de
   `expires_in`.
3. Em cada chamada a `{issuer}/api/v1/...`:
   - `Authorization: DPoP` e uma proof com `ath`;
   - uma assinatura RFC 9421:
     - `Signature-Input: sig1=("@method" "@scheme" "@authority" "@path" "@query" "authorization"
       "dpop" ...);created=…;expires=…(≤60 s);nonce="<único>";keyid="<kid http_signature>";alg="ecdsa-p256-sha256";tag="identra-management"`;
   - requisições com corpo: `Content-Type` e `Content-Digest: sha-256=:<base64>:` cobertos;
   - criações (`POST /users`, `POST /clients`): `Idempotency-Key` coberto.
4. **Retry de criação:** reutilize a mesma `Idempotency-Key` com DPoP, nonce e assinatura
   **novos**:
   - mesmo conteúdo devolve a resposta original (`201`);
   - conteúdo diferente devolve `409 idempotency_conflict`;
   - um conflito de dados (por exemplo, e-mail já usado) devolve `409` e não fica registrado.
5. Reenviar uma requisição assinada idêntica sempre falha com `401`, mesmo em outra instância.

O api-to-test implementa este fluxo em `internal/adapters/identra/management.go`.

## 9. Erros comuns

| Resposta | Causa provável |
|---|---|
| `400 use_dpop_nonce` | Esperado: repita uma vez com proof (e assertion) novas contendo o nonce. |
| `400`/`401 invalid_dpop_proof` | `htu` diferente da URL pública, proof reutilizada, relógio fora de ±5 s, `ath` ausente ou incorreto. |
| `401 invalid_client` | Assertion com `aud`, `typ`, `kid` ou chave errados, `jti` reutilizado ou chave revogada. |
| `401` com `WWW-Authenticate: DPoP` | Token apresentado como Bearer, sem proof, ou token expirado. |
| `403 insufficient_scope` | Permissão da conta de serviço ausente ou retirada (a checagem é feita a cada chamada). |
| `400` em caminho com `//`, `%2F`, `..` | Alvo ambíguo: o Identra não normaliza caminhos. |
| `429` | Limite de taxa excedido (políticas por endpoint combinando `ip_prefix` e dimensões individualizadas como `client_id` ou `sub`, com separação leitura/escrita na API de gestão e contadores compartilhados em PostgreSQL nos fluxos críticos de login/MFA/SMTP). Respeite o header dinâmico `Retry-After`. |
| `503` | Banco indisponível, prazo de 20 s excedido ou indisponibilidade do store fail-closed de rate limiting em PostgreSQL (`temporarily_unavailable`). Tente de novo com credenciais novas. |

### Alteração de e-mail pelo usuário e impacto em claims/sessões

- A claim permanente `sub` (`user.id`) **nunca muda** quando o usuário altera seu e-mail no portal `/account`.
- Enquanto a alteração está pendente de confirmação, `/userinfo`, ID tokens e novos access tokens continuam emitindo o e-mail atual, com o `email_verified` que ele já tinha.
- Após a confirmação atômica do novo e-mail, `/userinfo` e novos tokens emitem imediatamente o novo endereço com `email_verified: true`. Em domínios com login por e-mail, todas as sessões e refresh tokens de outros dispositivos (ou todas as sessões, caso confirmado em outro navegador) são revogados atomicamente com envio de **OIDC Back-Channel Logout** aos clientes cadastrados; tokens de acesso opacos e `/introspect` refletem a revogação na hora (JWTs `at+jwt` validados localmente expiram ao fim do TTL curto).
- Quando o domínio usa outro campo de login (por exemplo, CPF), a troca de e-mail não encerra sessões nem tokens, e um usuário **pode autenticar com `email_verified: false`**. Não use `email` para autorizar ou vincular contas sem checar essa claim. Em domínios com login por e-mail, só entra quem já verificou o endereço.
- `claim_mappings` personalizados não emitem atributos que o próprio usuário edita, para que ele não escolha valores usados em autorização. A exceção é o atributo de e-mail do domínio, emitido só quando verificado. Se uma claim personalizada deixou de aparecer após a atualização, procure no log o aviso com o client e o atributo e desmarque a edição pelo usuário.
