# ADR-0003: Isolamento Multi-Realm em Múltiplas Camadas e PostgreSQL RLS

- **Status:** Aceita
- **Data:** 2026-12-06

## Contexto
O isolamento entre realms é requisito de segurança não negociável. Nenhum bug isolado ou consulta mal parametrizada deve permitir acesso cruzado entre realms.

## Decisão
Implementar defesa em profundidade em 7 camadas:
1. `slug` imutável por realm e `issuer` construído exclusivamente a partir de `PUBLIC_BASE_URL` confiável.
2. Contexto de realm obrigatório injetado por middleware.
3. Foreign Keys compostas `(realm_id, id)` no PostgreSQL.
4. `ENABLE` e `FORCE ROW LEVEL SECURITY` em tabelas de realm, com `identra_app` sem `SUPERUSER` e sem `BYPASSRLS`. Na tabela global `rate_limit_buckets`, o isolamento entre realms é criptográfico via chave HMAC-SHA256 que inclui `realm_id` ([ADR-0014](0014-rate-limiting-hibrido.md)).
5. Chaves criptográficas exclusivas por realm.
6. Cookies SSO e de vínculo de autorização (`identra_login_binding`) isolados por `Path=/realms/{slug}`.
7. Domínio administrativo separado.

## Consequências
- **Positivas:** Proteção robusta contra IDOR/BOLA, confused deputy e vazamento entre tenants mesmo diante de falhas na camada de aplicação.
- **Negativas:** Toda operação de realm no banco deve obrigatoriamente passar por `WithinRealmTx` (`set_config(..., true)`).
