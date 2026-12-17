# ADR-0005: Dynamic User Schema com JSONB, JSON Schema 2020-12 e `user_unique_attributes`

- **Status:** Aceita
- **Data:** 2026-12-06

## Contexto
Cada realm do Identra deve permitir perfis de usuários completamente diferentes (ex.: `email + name`, `cpf + registration`, `department + access_level`) sem migrations DDL, recompilação ou reinicialização do servidor, mantendo unicidade garantida sob concorrência e proteção contra mass assignment, DoS e enumeração offline de identificadores sensíveis.

## Decisão
1. **Armazenamento de Perfil:** Coluna `users.attributes` (`JSONB`) separada estritamente de credenciais (`user_credentials`) e flags estruturais (`enabled`, `locked_until`, `schema_version`).
2. **Definição e Validação:** `user_schema_versions` armazena a definição declarativa por realm e compila para **JSON Schema Draft 2020-12** com `additionalProperties: false` via `github.com/santhosh-tekuri/jsonschema/v6`, além de validadores Go dedicados para tipos especializados (`email`, `cpf`, `phone`, `date`, `datetime`) e limites rígidos (máx. 50 atributos, 32 KiB por documento, profundidade máxima 2, regex RE2 ≤ 256 chars).
3. **Unicidade e Login:** Tabela auxiliar `user_unique_attributes` com `UNIQUE (realm_id, attribute_id, normalized_value)` e FK composta `(realm_id, user_id) -> users(realm_id, id)` atualizada atomicamente na mesma transação `WithinRealmTx`.
4. **Identificadores Sensíveis:** Atributos marcados `sensitive: true` combinados com `unique: true` ou `login_identifier: true` (ex.: CPF) têm seu índice `normalized_value` armazenado como `hmac:<hex>` via HMAC-SHA256 com chave derivada por `(realm_id, attribute_id)` via HKDF-SHA256 da Master Key, evitando enumeração offline mantendo busca O(1).

## Consequências
- **Positivas:** Evolução dinâmica por realm sem alterações de DDL, atomicidade garantida pelo PostgreSQL sob concorrência, zero sobrescrita de claims OIDC reservadas ou campos de segurança.
- **Negativas:** Buscas indexadas por unicidade dependem de consistência transacional entre `users.attributes` e `user_unique_attributes` (garantida pelo repositório).

## Atualização de 15/12/2026

Remover um atributo preenchido exige limpeza explícita dos perfis. A publicação retorna HTTP 409 com os nomes em `blocking_attributes` e preserva a versão publicada. Listagens administrativas e respostas de gerenciamento mascaram atributos sensíveis e falham se não puderem aplicar essa política. Administradores autorizados veem os valores originais no detalhe e nas respostas de criação e atualização.

## Atualização de 17/12/2026

O [ADR-0016](0016-atributos-de-identidade-e-login-unico.md) limita o schema a um atributo de cada tipo de identidade (`email`, `phone`, `cpf`, `cnpj`), sempre único, e a um só campo de login.
