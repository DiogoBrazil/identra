# ADR-0006: Access Tokens JWT de Curta Duração e Introspection Opcional

- **Status:** Aceita
- **Data:** 2026-12-06

## Contexto
APIs protegidas precisam validar access tokens com baixa latência e sem transformar o IdP em ponto único síncrono de gargalo, mas APIs altamente sensíveis podem exigir verificação imediata de revogação de sessão ou usuário.

## Decisão
1. **Access Tokens:** Emitidos como **JWT assinados (ES256 por padrão, conforme RFC 9068)** com validade curta padrão de **5 minutos** (`300s`, configurável por client entre `60s` e `900s`) e payload mínimo (`iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `client_id`, `scope` e `cnf.jkt` para vínculo DPoP conforme [ADR-0010](0010-perfil-de-seguranca-de-clients.md) — sem PII desnecessária).
2. **Introspection (RFC 7662):** O registro `issued_access_tokens` é persistido vinculado à `user_session_id` para permitir que APIs sensíveis consultem `/realms/{slug}/introspect` quando precisarem de revogação imediata.
3. **Perfil RFC 9068 (revisão de 2026-12-10):**
   - O access token JWT leva o cabeçalho `typ: at+jwt` e a claim `scope` com os escopos concedidos.
   - O ID token é emitido só para o client (`aud = [client_id]`), mesmo quando o client tem audiências adicionais. Uma API que confere `aud` recusa um ID token apresentado como bearer.
   - A zitadel não oferece essas opções, então `internal/adapters/inbound/oidc/tokens.go` substitui `op.CreateTokenResponse` nos grants de code e refresh, mantendo as chamadas de storage da biblioteca.
4. **Quem pode introspectar:** só um client confidencial autenticado por `private_key_jwt` ([ADR-0010](0010-perfil-de-seguranca-de-clients.md)) que seja o emissor do token ou esteja em suas audiências. Para qualquer outro, a resposta é `active: false`, igual à de um token desconhecido. A API que usa introspecção deve ser cadastrada como client confidencial, e seu `client_id` deve constar nas audiências do client que emite os tokens.
5. **Contas de serviço (revisão de 2026-12-10):** tokens `client_credentials` seguem o mesmo perfil (`typ: at+jwt`, ES256), mas são endereçados só à API de gerenciamento do realm e não são gravados em `issued_access_tokens`. Por isso não aparecem na introspecção. A revogação vem da checagem ao vivo do client a cada chamada ([ADR-0009](0009-contas-de-servico-e-api-de-gerenciamento.md)).
6. **Claims e UserInfo:** Atributos de perfil do schema dinâmico nunca entram automaticamente no access token nem no ID token. O que cada token recebe é configurado por realm e por client conforme o [ADR-0008](0008-claims-tokens-sessoes-e-recuperacao.md), que também introduz access tokens opacos opcionais.

## Consequências
- **Positivas:** Baixa latência e independência para a maioria das APIs, com transparência sobre a janela de até 5 minutos na validação puramente local e opção de revogação imediata via `/introspect`.
- **Negativas:** Cada emissão de access token de usuário grava uma linha leve em `issued_access_tokens`. O janitor de retenção (`usecase/maintenance`, a cada 15 minutos) apaga as linhas uma hora após a expiração.
- **Resource servers** devem exigir `Authorization: DPoP` (conferindo a prova DPoP, `cnf.jkt` e `ath` conforme [ADR-0010](0010-perfil-de-seguranca-de-clients.md)), além de assinatura (JWKS), `iss`, `aud`, `exp` e `typ: at+jwt`; a claim `scope` permite autorizar por escopo sem introspecção.
