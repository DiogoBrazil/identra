# ADR-0007: Gerenciamento de Chaves por Realm e Envelope Encryption com Master Key Externa

- **Status:** Aceita
- **Data:** 2026-12-06

## Contexto
Cada realm precisa de chaves assimétricas isoladas para assinar tokens OIDC, além de segredos sensíveis em repouso (segredos TOTP de usuários e administradores, destinatários e payloads do outbox SMTP).

## Decisão
1. **Algoritmo padrão:** **ES256 (ECDSA P-256)** por realm (`RS256` opcional para compatibilidade), com `kid` aleatório de 128 bits.
2. **Envelope Encryption:** Chaves privadas (PKCS#8) e segredos TOTP/outbox são criptografados com **AES-256-GCM** usando subchaves derivadas por propósito via **HKDF-SHA256** a partir de uma **Master Key** externa ao PostgreSQL (Docker Secret `/run/secrets/identra_master_key` ou variável de ambiente em dev), com AAD vinculando ao `realm_id`/`admin_id`.
3. **Ciclo de Vida das Chaves de Realm:**
   - `active`: assina novos tokens e publica no JWKS.
   - `verify_only`: não assina novos tokens, mas permanece no JWKS durante a janela de coexistência na rotação periódica.
   - `revoked`: removida imediatamente do JWKS na rotação emergencial pós-comprometimento.
4. **Rotação da Master Key:** Subcomando CLI `identra rotate-master-key --old-key-file=... --new-key-file=...` re-criptografa `signing_keys.private_key_enc`, `administrators.totp_secret_enc` e `user_credentials` (`type='totp'`) de forma transacional.

## Consequências
- **Positivas:** Comprometimento isolado do banco de dados não expõe chaves privadas nem segredos MFA; a rotação de chaves de assinatura por realm permite coexistência temporária.
- **Negativas:** Backup do PostgreSQL deve sempre ser acompanhado de backup seguro e separado da Master Key.

## Atualização de 15/12/2026

A troca da chave mestra é offline. A mesma transação abrange todos os realms, TOTP ativo e pendente, destinatários e conteúdo do outbox e reconstrução dos índices HMAC sensíveis. A aplicação e os workers permanecem parados durante a troca. Consulte o [procedimento operacional](../OPERATIONS.md).
