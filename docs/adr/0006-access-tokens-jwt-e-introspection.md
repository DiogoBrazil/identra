# ADR-0006: Access Tokens JWT de Curta Duração e Introspection Opcional

- **Status:** Aceita
- **Data:** 2026-12-06

## Contexto
APIs protegidas precisam validar access tokens com baixa latência e sem transformar o IdP em ponto único síncrono de gargalo, mas APIs altamente sensíveis podem exigir verificação imediata de revogação de sessão ou usuário.

## Decisão
1. **Access Tokens:** Emitidos como **JWT assinados (ES256 por padrão, conforme RFC 9068)** com validade curta padrão de **5 minutos** (`300s`, configurável por client entre `60s` e `900s`) e payload mínimo (`iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `client_id`, `scope` — sem PII desnecessária).
2. **Introspection (RFC 7662):** O registro `issued_access_tokens` é persistido vinculado à `user_session_id` para permitir que APIs sensíveis consultem `/realms/{slug}/oauth/introspect` (ou `/introspect`) quando precisarem de revogação imediata.
3. **Claims e UserInfo:** Atributos de perfil do schema dinâmico nunca entram automaticamente no access token nem no ID token. O que cada token recebe é configurado por realm e por client conforme o [ADR-0008](0008-claims-tokens-sessoes-e-recuperacao.md), que também introduz access tokens opacos opcionais.

## Consequências
- **Positivas:** Baixa latência e independência para a maioria das APIs, com transparência sobre a janela de até 5 minutos na validação puramente local e opção de revogação imediata via `/introspect`.
- **Negativas:** Cada emissão de access token grava uma linha leve em `issued_access_tokens` (limpeza periódica por `expires_at` planejada).
