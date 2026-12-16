# ADR-0010: Perfil de segurança de clients — private_key_jwt, DPoP, HTTP Message Signatures, antirreplay e idempotência

- **Status:** Aceita
- **Data:** 2026-12-13
- **Substitui:** a autenticação por segredo do ADR-0009 (`client_secret_basic`, Bearer)
- **Complementa:** ADR-0006, ADR-0008, ADR-0009, ADR-0011

## Contexto

O ADR-0009 criou as contas de serviço e a API de gerenciamento autenticadas por segredo
compartilhado e tokens Bearer. A evolução de segurança (originalmente definida em
`plano-evolucao-seguranca-identra.md`, arquivado e removido após consolidação nos ADRs)
eliminou segredos, Basic e Bearer:

- clients confidenciais passaram a se autenticar por chave assimétrica;
- todo access token passou a ser vinculado a uma chave DPoP;
- toda chamada de gestão passou a ser assinada (RFC 9421).

Este ADR torna normativo o contrato implementado. Ele inclui também as correções da auditoria
independente de dezembro de 2026
(`docs/audits/auditoria-independente-evolucao-seguranca.md`).

## Decisão

### 1. Política por natureza do client

| Client | Autenticação no Identra | Apresentação do token | Assinatura HTTP |
|---|---|---|---|
| Público (SPA, mobile) | `none`: Code + PKCE S256, `state`, `nonce` e `dpop_jkt` | DPoP com chave não exportável do client; o refresh fica vinculado à mesma chave | Não |
| Confidencial (web, BFF) | `private_key_jwt` em `/token`, `/introspect` e `/revoke` | DPoP; no refresh, pode apresentar outra chave DPoP | Só quando atua como conta de serviço |
| Conta de serviço (M2M) | `private_key_jwt` em `client_credentials` | DPoP; sem refresh | Obrigatória em toda a API de gestão |

Não existem segredo de client, `client_secret_basic`, `client_secret_post` nem tokens Bearer.
Um token criptograficamente válido apresentado como Bearer é recusado.

### 2. Chaves de client

- **Cadastro:**
  - chaves públicas P-256 (JWK sem material privado) por realm, client, finalidade
    (`client_auth` ou `http_signature`) e `kid`, com vigência e revogação;
  - o thumbprint (RFC 7638) é único por realm, de modo que o mesmo material não serve a duas
    finalidades;
  - um `kid` revogado não é reciclado.
- **Custódia:**
  - o primeiro cadastro é feito pelo console administrativo;
  - administradores globais gerenciam chaves em qualquer realm;
  - administradores de realm precisam de delegação explícita, concedida só por um global;
  - contas de serviço não gerenciam credenciais.
- **Resolução:** só pelo cadastro local. `jku`, `x5u` e chaves embutidas na requisição nunca
  definem a identidade.

### 3. `private_key_jwt` (RFC 7523 / RFC 10070)

- **Formato:**
  - JWS compacto com `alg ES256`, `typ client-authentication+jwt` e `kid`;
  - `iss = sub = client_id`;
  - `aud` com um único valor, idêntico ao issuer do realm;
  - `iat`, `exp` e `jti` obrigatórios; `nbf` é validado quando presente.
- **Prazos:** `0 < exp − iat ≤ 60 s`, com tolerância de 5 s.
- **Antirreplay:** o `jti` é consumido uma única vez no espaço `(realm, client,
  client_assertion)`, compartilhado por token, introspecção e revogação. Cada retry exige uma
  assertion nova.
- **Parâmetros:** os parâmetros de segurança aparecem exatamente uma vez. Credenciais
  conflitantes ou Basic são recusados.

### 4. DPoP (RFC 9449)

- **Proof:** `typ dpop+jwt`, `alg ES256` e JWK P-256 no header, com:
  - `htm` e `htu`, este calculado a partir da origem pública configurada (sem query);
  - `iat` de até 60 s, com tolerância de 5 s;
  - `jti` de uso único;
  - `ath` quando há access token.
- **Autorização:** `dpop_jkt` é obrigatório junto com PKCE S256 e comparado à chave da proof
  na troca do code.
- **Nonce do servidor no `/token`:**
  - o Identra responde `400 use_dpop_nonce` com `DPoP-Nonce`;
  - o nonce é aleatório, válido por 60 s e vinculado ao realm e à chave;
  - o client repete com proof **e** assertion novas.
- **Emissão:** os tokens recebem `cnf.jkt` e a resposta traz `token_type=DPoP`, inclusive nas
  renovações.
- **Refresh:** o público exige a mesma chave. O confidencial autentica com uma assertion nova e
  pode apresentar outra chave.
- **Resource servers (UserInfo, gestão e APIs de terceiros):** exigem `Authorization: DPoP` e
  verificam token, `cnf.jkt`, proof, `ath`, método, destino, tempo e replay.

### 5. HTTP Message Signatures (RFC 9421) na API de gestão

- **Assinatura:** exatamente uma, com tag `identra-management`, `alg ecdsa-p256-sha256`,
  `keyid`, `created`, `expires` (validade ≤ 60 s, tolerância de 5 s) e `nonce`.
- **Componentes cobertos:** `@method`, `@scheme`, `@authority`, `@path`, `@query`,
  `authorization` e `dpop`.
- **Requisições com corpo:** cobrem também `content-type` e `content-digest`
  (`sha-256`, RFC 9530). Criações cobrem ainda `idempotency-key`.
- **Ordem do digest:** o `Content-Digest` é comparado com os bytes recebidos antes de qualquer
  acesso ao banco e antes do parse JSON.
- **Chave:** resolvida por realm, client autenticado pelo token, finalidade `http_signature` e
  `keyid`.

### 6. Antirreplay e aceitação numa única transação (correção P1)

Assertion, proof DPoP e assinatura HTTP usam namespaces de replay distintos (`client_assertion`,
`dpop_as`, `dpop_userinfo`, `dpop_management` e `http_signature`). Em todos, a aceitação é um
`INSERT … ON CONFLICT DO NOTHING RETURNING`: conflito é replay; erro de banco ou timeout é
indisponibilidade e bloqueia a operação (fail-closed).

A verificação de assertion e de assinatura HTTP acontece numa **única transação, numa única
conexão do pool** (`ClientKeyLookup.AcceptWithActiveKey`):

1. `SELECT … FOR SHARE` da chave ativa e do client. A revogação concorrente espera o commit, o
   que dá uma ordem observável entre autenticação e revogação.
2. Verificação criptográfica (só CPU, sem I/O).
3. Consumo do identificador de replay na mesma transação.

**Motivo.** A versão anterior mantinha a conexão da chave bloqueada enquanto pedia outra
conexão ao pool para o replay. Com concorrência igual ou maior que o tamanho do pool, todas as
requisições esperavam umas pelas outras (deadlock do pool).

**Preservado:**

- a ordem estrutura → criptografia → replay;
- a imunidade ao rollback do negócio: a aceitação é independente e confirmada antes de
  `WithinRealm`.

**Teste.** `TestPostgreSQL19ConcurrencyAbovePoolCapacity` roda 16 requisições concorrentes com
pool 2 e falha no código anterior.

Toda requisição HTTP tem prazo de **20 s** (`router.RequestDeadline`), menor que o
`WriteTimeout` de 30 s. O pgx respeita o contexto ao adquirir conexões e nas queries, então
nenhuma espera fica indefinida.

### 7. Idempotência de criações na gestão (correção P2)

- **Escopo:** `POST /users` e `POST /clients` exigem `Idempotency-Key` coberto pela assinatura.
- **Mesma transação:** a reserva da chave, o efeito, a auditoria e o registro da resposta ficam
  na mesma transação de realm.
- **Repetição:** com o mesmo digest, devolve a resposta registrada; com digest diferente, `409
  idempotency_conflict`.
- **Respostas não registradas:**
  - respostas `5xx`, com toda a transação descartada;
  - erros `4xx` em que o PostgreSQL abortou a transação (por exemplo, `unique_violation` em
    e-mail duplicado). O Identra devolve o erro real (`409`), não registra nada, e uma nova
    tentativa com a mesma chave executa de novo.
- **Respostas registradas:** os demais `4xx`, como a recusa de permissão. A auditoria
  `management.access_denied` gravada na mesma transação precisa persistir.

**Alternativa descartada.** "Registrar apenas 2xx" desfaria essa auditoria de recusa.

**Concorrência.** A mesma chave em paralelo é serializada pela chave primária: o segundo pedido
espera o primeiro. Se o primeiro desfez a transação, o segundo executa sem duplicidade.

### 8. Gestão e permissões

Continuam válidas as regras do ADR-0009:

- permissões fixas `identra:*`, checadas ao vivo em cada chamada;
- o token de serviço é destinado a `{issuer}/api/v1`;
- não há escalada de privilégios;
- atributos sensíveis são mascarados;
- as escritas são auditadas;
- os limites seguem as políticas `mgmt.read` e `mgmt.write` (por `ip_prefix` e por `client`, **por instância**), conforme [ADR-0014](0014-rate-limiting-hibrido.md).

## Consequências

- **Positivas:**
  - não há segredo compartilhado a vazar ou girar;
  - um token roubado não serve sem a chave DPoP;
  - uma requisição de gestão interceptada não pode ser repetida nem ter alvo, query ou corpo
    alterados;
  - a capacidade não colapsa com concorrência acima do pool.
- **Negativas:**
  - SDKs precisam suportar `typ client-authentication+jwt`, `aud` igual ao issuer, o desafio
    `use_dpop_nonce` e RFC 9421;
  - cada aceitação grava uma linha de replay (limpeza periódica);
  - o relógio dos clients precisa estar a menos de 5 s do servidor.
- **Implantação:** proxies precisam preservar método, autoridade, caminho, query, corpo e os
  cabeçalhos assinados, e não podem reenviar requisições (ADR-0011).

## Atualização de 15/12/2026

O campo `default_scopes` sugere os escopos dos exemplos de integração. A criação e a edição validam o conjunto efetivo permitido (incluindo `openid`) bem como os endpoints do client (`allowed_origins`, `audiences` e `backchannel_logout_uri`, sujeito à política de callback anti-SSRF). A autorização considera somente os escopos pedidos e permitidos, vincula o pedido ao navegador iniciador via *login-binding* (`migrations/00020_login_binding.sql`) e garante emissão única de código por autorização (`migrations/00019_authorization_code_lookup.sql`), inclusive com callbacks concorrentes.
