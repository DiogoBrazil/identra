# ADR-0002: Escolha de `github.com/zitadel/oidc/v3` como Motor OpenID Provider

- **Status:** Aceita
- **Data:** 2026-12-06

## Contexto
Precisamos implementar um OpenID Provider (servidor) compatível com OAuth 2.0 Security BCP (RFC 9700), PKCE S256, Discovery, JWKS, UserInfo, Introspection, Revocation e Logout, suportando múltiplos realms com issuers isolados.

## Decisão
Adotar `github.com/zitadel/oidc/v3` (Apache 2.0), validado antecipadamente por PoC técnica multi-realm na Fase 1.

## Alternativas Consideradas
- `github.com/ory/fosite`: excelente framework baixo nível com interface `Transactional`, porém exige implementar manualmente Discovery, JWKS, UserInfo e Logout.
- `github.com/authelia/oauth2-provider`: fork do Fosite acoplado ao roadmap do Authelia.

## Consequências
- **Positivas:** Menor superfície de código de protocolo mantida internamente, suporte nativo a Discovery/JWKS/UserInfo/Logout e resolução de issuer por request.
- **Negativas:** Atomicidade do consumo de *authorization codes*, emissão única de código por `auth_request_id` (`migrations/00019_authorization_code_lookup.sql`), vínculo da solicitação de autorização ao navegador iniciador (*login-binding*, `migrations/00020_login_binding.sql`) e rotação/detecção de reuso de *refresh tokens* devem ser garantidas explicitamente na nossa camada `op.Storage` e nos handlers sobre PostgreSQL.
