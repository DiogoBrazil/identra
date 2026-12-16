# ADR-0007: Gerenciamento de Chaves por Realm e Envelope Encryption com Master Key Externa

- **Status:** Aceita
- **Data:** 2026-12-06

## Contexto
Cada realm precisa de chaves assimétricas isoladas para assinar tokens OIDC, além de segredos sensíveis em repouso (segredos TOTP de usuários e administradores, destinatários e payloads do outbox SMTP).

## Decisão
1. **Algoritmo padrão:** **ES256 (ECDSA P-256)** por realm (`RS256` opcional para compatibilidade), com `kid` aleatório de 128 bits.
2. **Envelope Encryption e derivação de chaves:** Chaves privadas (PKCS#8) e segredos TOTP/outbox são criptografados com **AES-256-GCM** usando subchaves derivadas por propósito via **HKDF-SHA256** a partir de uma **Master Key** externa ao PostgreSQL (Docker Secret `/run/secrets/identra_master_key` ou variável de ambiente em dev), com AAD vinculando ao `realm_id`/`admin_id`. O rate limiter também deriva sua chave HMAC-SHA256 via **HKDF-SHA256** com contexto `identra:ratelimit:key-hash:v1` ([ADR-0014](0014-rate-limiting-hibrido.md)). Já as chaves efêmeras de runtime `mfaCookieKey` (`identra:auth:mfa-cookie:`) e `tokenEncKey` (`identra:oidc:token-enc:`) são derivadas por SHA-256 com separação de domínio sobre a `MASTER_KEY` (`internal/bootstrap/app.go`). Em `ENV=production`, o binário recusa iniciar com a `MASTER_KEY` de desenvolvimento publicada no repositório.
3. **Ciclo de Vida das Chaves de Realm:**
   - `active`: assina novos tokens e publica no JWKS.
   - `verify_only`: não assina novos tokens, mas permanece no JWKS durante a janela de coexistência na rotação periódica.
   - `revoked`: removida imediatamente do JWKS na rotação emergencial pós-comprometimento.
4. **Rotação da Master Key:** Subcomando CLI `identra rotate-master-key --old-key-file=... --new-key-file=... [--timeout=30m]` re-criptografa `signing_keys.private_key_enc`, `administrators.totp_secret_enc`, `user_credentials` (`type='totp'`), TOTP pendente e registros do outbox, reconstrói índices HMAC sensíveis e limpa `rate_limit_buckets` (`DELETE FROM rate_limit_buckets`, [ADR-0014](0014-rate-limiting-hibrido.md)) na mesma transação.

## Consequências
- **Positivas:** Comprometimento isolado do banco de dados não expõe chaves privadas nem segredos MFA; a rotação de chaves de assinatura por realm permite coexistência temporária.
- **Negativas:** Backup do PostgreSQL deve sempre ser acompanhado de backup seguro e separado da Master Key.

## Atualização de 15/12/2026

A troca da chave mestra é offline, com prazo configurável via `--timeout` (padrão `30m`). A mesma transação abrange todos os realms, TOTP ativo e pendente, destinatários e conteúdo do outbox, reconstrução dos índices HMAC sensíveis e limpeza atômica de `rate_limit_buckets` (`DELETE FROM rate_limit_buckets`, cujas chaves HMAC dependem da `MASTER_KEY`, conforme [ADR-0014](0014-rate-limiting-hibrido.md)). A aplicação e os workers permanecem parados durante a troca. Consulte o [procedimento operacional](../OPERATIONS.md).
