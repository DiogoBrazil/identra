// Playbook builder for /docs/llm/servidor-de-recursos.md (Backend / Resource Server integration).
// Single source of truth: code comes directly from examples/go-resource-server/ via examples.ts;
// protocol invariants, error matrix, migration and report template come from fragments.ts.
import {
	agentInstructions,
	finalReportSection,
	fromExample,
	fromSlice,
	identraStrictProfile,
	migrationSection,
	sharedErrorMatrix,
} from '../fragments';

export function buildResourceServerMarkdown(): string {
	return [
		`# Identra — Guia de Integração Backend / Servidor de Recursos (API) para Agentes de Código

## 1. Objetivo da tarefa

Proteger os endpoints de uma API (servidor de recursos) para que aceite exclusivamente tokens de acesso vinculados a **DPoP** emitidos pelo **Identra**, validando o token e a prova DPoP em cada requisição e integrando a identidade autenticada ao modelo de autorização da aplicação existente.

### Diferenciação dos tipos de integração (NÃO misturar responsabilidades)

Identifique exatamente qual papel esta API desempenha antes de escrever código ou pedir configurações:

| Papel da aplicação | O que faz | Precisa de credencial privada no Identra? |
|---|---|---|
| **Servidor de recursos (JWT local — padrão)** | Valida access tokens JWT (\`typ: at+jwt\`, \`ES256\`) localmente usando o JWKS público do domínio + prova DPoP. | **NÃO.** Usa apenas o emissor e chaves públicas (JWKS). **Não** crie conta de serviço nem client confidencial para isso. |
| **Servidor de recursos (tokens opacos / introspecção)** | Consulta \`POST {emissor}/introspect\` para validar tokens opacos (ou checar revogação imediata de JWT de usuário) + valida prova DPoP contra \`cnf.jkt\`. | **SIM.** Requer aplicação confidencial listada em \`aud\` + chave \`client_auth\` (\`private_key_jwt\`). |
| **Cliente OIDC confidencial (Web/BFF)** | Inicia login de usuários (\`authorization_code\`) e troca \`code\` no servidor. | **SIM** (\`client_auth\` + DPoP). Fluxo distinto de um servidor de recursos puro. |
| **Conta de serviço (M2M — API de gestão)** | Obtém token \`client_credentials\` exclusivamente para a API de gerenciamento do Identra (\`aud = ["{emissor}/api/v1"]\`). Não emite tokens para APIs de negócio arbitrárias. | **SIM** (\`client_auth\` + \`http_signature\` RFC 9421 + DPoP). Não necessária para proteger endpoints da sua API. |
| **Consumidor da API de gerenciamento do Identra** | Chama \`{emissor}/api/v1\` para administrar usuários/clients/domínio. | **SIM** (\`client_auth\` + \`http_signature\` RFC 9421 + DPoP). Use o guia dedicado de Conta de Serviço apenas se a API realmente precisar administrar o Identra. |

> **Regra de ouro:** se o objetivo é apenas proteger rotas da sua API validando tokens JWT emitidos pelo Identra, **não** peça ao desenvolvedor chaves privadas, **não** crie conta de serviço e **não** implemente endpoints administrativos do Identra.`,

		agentInstructions('Go (somente biblioteca padrão)'),

		`### Seleção de bibliotecas

Prefira bibliotecas JOSE/JWT consolidadas no ecossistema da aplicação (evite criptografia manual em produção), mas **verifique todos estes requisitos antes de adotá-las**:

- Restrição estrita de algoritmo para **somente \`ES256\`** (rejeitar \`none\`, \`RS256\`, \`HS256\`, etc.);
- Validação do header \`typ: "at+jwt"\` (case-insensitive conforme RFC 9068 §2.1);
- Cache de JWKS com refresh por \`kid\` desconhecido (com cooldown) **e** expiração periódica (TTL);
- Validação de \`iss\`, \`aud\`, \`exp\`, \`nbf\`, \`iat\`, \`sub\`, \`jti\` e leitura de \`cnf.jkt\`;
- Capacidade de validar a prova DPoP (\`typ: dpop+jwt\`, \`ES256\`, \`jwk\` embutida, cálculo de thumbprint RFC 7638, \`htm\`, \`htu\`, \`ath\`, \`iat\`, \`jti\` com anti-replay).

Exemplos de bibliotecas JOSE sólidas (a validação de prova DPoP e anti-replay geralmente é uma pequena camada sobre a biblioteca JOSE):
- **Node.js / TypeScript:** \`jose\` (\`createRemoteJWKSet\`, \`jwtVerify\`, \`calculateJwkThumbprint\`);
- **Go:** \`github.com/lestrrat-go/jwx/v3\` ou \`github.com/go-jose/go-jose/v4\` (ou stdlib como no exemplo de referência);
- **Python:** \`joserfc\` ou \`PyJWT\` (com \`cryptography\`);
- **Java / Kotlin:** \`nimbus-jose-jwt\`;
- **.NET:** \`Microsoft.IdentityModel.JsonWebTokens\`.`,

		identraStrictProfile('backend'),

		`## 2. Informações necessárias

Inspecione primeiro o projeto existente para detectar configurações já presentes. **Solicite ao desenvolvedor apenas os valores ausentes e decisões de autorização/provisionamento que não estiverem claras no código.**

### Modo padrão — Validação local de JWT (sem segredos)

| Informação | Obrigatória | Finalidade | Onde encontrar | Exemplo fictício (NÃO usar em produção) | Classificação |
|---|---|---|---|---|---|
| Emissor (\`IDENTRA_ISSUER\`) | Sim | Discovery, JWKS e validação exata de \`iss\` | Console → **Aplicações** → **Integração OpenID Connect** → **Emissor (Issuer)** | \`https://sso.example.com/realms/acme\` | Pública |
| Identificador da API (\`API_AUDIENCE\`) | Sim | Validar que \`aud\` do token destina-se a esta API | Valor cadastrado em **Audiências adicionais** das aplicações clientes no console | \`acme-api\` | Pública |
| Origem pública da API (\`API_PUBLIC_ORIGIN\`) | Sim | Reconstruir a URL pública canônica para validar \`htu\` da prova DPoP | URL pública externa da API (como o cliente a chama, incluindo prefixo se o proxy o remover) | \`https://api.example.com\` | Pública |
| Clientes permitidos (\`API_ALLOWED_CLIENTS\`) | Opcional | Restringir quais \`client_id\` podem chamar a API (vazio = qualquer aplicação do domínio com \`aud\` válido) | Console → **Aplicações** → **Identificador da aplicação (client_id)** | \`acme-web\` | Pública |
| Origens CORS (\`API_CORS_ORIGINS\`) | Opcional (obrigatório se chamada por SPA em outra origem) | Liberar preflight e expor \`WWW-Authenticate\` | Origem HTTPS exata da SPA consumidora | \`https://app.example.com\` | Pública |
| Armazenamento de replay DPoP | Sim em produção (múltiplas réplicas) | Garantir uso único de \`jti\` entre réplicas (ex.: Redis, PostgreSQL) | Infraestrutura já existente na API | Redis/PostgreSQL já usado pelo projeto | Infraestrutura |
| Modelo de autorização e vínculo de usuário | Decisão de negócio | Preservar roles/policies locais, provisionamento e mapeamento \`(iss, sub)\` | Código da API ou confirmação com o desenvolvedor | Autorização local por roles + vínculo \`(iss, sub)\` | Arquitetura |
| Estratégia de migração *(se substituindo outro IdP/auth)* | Decisão de negócio (só em migração) | Definir corte imediato vs convivência temporária (\`dual-auth\`), *backfill* de \`(iss, sub)\` e eventuais chamadores M2M | Confirmação com o desenvolvedor | Corte coordenado com *backfill* prévio | Arquitetura |

### Somente se usar tokens opacos ou introspecção (\`/introspect\`)

Solicite os itens abaixo **apenas** se a aplicação cliente emitir tokens com **Formato do token de acesso: Opaco** ou se houver requisito explícito de revogação imediata via introspecção:

| Informação adicional | Obrigatória | Finalidade | Exemplo fictício | Classificação |
|---|---|---|---|---|
| \`client_id\` confidencial da API | Sim (só introspecção) | Autenticar a API no \`/introspect\` (deve constar em \`aud\` dos tokens) | \`acme-api\` | Pública |
| Chave privada \`client_auth\` (P-256) | Sim (só introspecção) | Assinar \`private_key_jwt\` | Secret manager / arquivo fora do Git | **Sensível** |
| \`kid\` da chave \`client_auth\` | Sim (só introspecção) | Header \`kid\` da asserção | \`acme-api-client-auth-2026-12\` | Pública |`,

		`## 3. Configuração no console do Identra

Para o modo padrão (JWT validado localmente), **não é necessário cadastrar a API como aplicação no Identra**. Basta configurar cada aplicação cliente (ex.: a SPA \`acme-web\`) que chamará esta API:

1. Abra **Aplicações** → clique em **Editar aplicação** na aplicação cliente.
2. Em **Escopos e audiência**:
   - **Audiências adicionais** *(obrigatório)*: adicione o identificador exato desta API (ex.: \`acme-api\`). Esse valor precisa ser idêntico ao \`API_AUDIENCE\` da API.
   - **Escopos permitidos** *(se a API exigir escopos)*: inclua os escopos da API (ex.: \`orders:read\`).
3. Em **Tokens**:
   - **Formato do token de acesso**: mantenha **JWT** para validação local (ou selecione **Opaco** se optar por introspecção).
   - **Token de acesso (segundos)**: escolha validade curta (60 a 900 s; padrão 300 s), pois JWTs validados localmente permanecem aceitos até \`exp\` mesmo após logout/revogação.
4. *(Opcional)* Em **Declarações do token**: marque **Incluir declarações padrão no token de acesso** apenas se a API precisar de dados de perfil diretamente no token (aumenta o tamanho do token; prefira identificar o usuário por \`sub\`).

### Configuração adicional somente para tokens opacos / introspecção
1. Em **Aplicações → Nova aplicação**, cadastre a API como **Confidencial (backend)** com \`client_id\` igual ao valor listado em **Audiências adicionais** dos clientes (ex.: \`acme-api\`). O console exige uma URI de redirecionamento HTTPS mesmo sem login interativo — informe uma URI HTTPS válida do seu domínio.
2. Gere um par ECDSA P-256 (salve a chave privada em **PKCS#8 PEM** no cofre/secret manager) e exporte a chave pública JWK com \`kty: "EC"\`, \`crv: "P-256"\`, \`x\`, \`y\`, \`kid\` (\`^[A-Za-z0-9._-]{1,128}$\`), \`use: "sig"\` e \`alg: "ES256"\`.
3. Clique em **Gerenciar credenciais** → **Cadastrar nova chave pública P-256** com finalidade **Autenticação da aplicação (client_auth · private_key_jwt)**.

### Erros comuns por configuração incorreta
- \`401 invalid_token\` (audiência): identificador da API ausente em **Audiências adicionais** do cliente.
- \`401 invalid_token\` (formato): cliente configurado com token **Opaco** enquanto a API espera JWT.
- \`/introspect\` retornando \`{"active": false}\`: API confidencial não está no \`aud\` do token, ou o token é de conta de serviço (\`client_credentials\`, que não é introspectável).`,

		migrationSection('backend'),,

		`## 4. Implementação passo a passo

### Etapas 1 a 3 — Análise da arquitetura, autenticação/autorização atuais e tipo de integração
- **Objetivo:** inspecionar framework HTTP, middlewares, modelo de usuário, roles/policies, banco de dados, cache/Redis disponível, CORS, proxy reverso e testes.
- **Decisão:** confirme se a API validará JWT localmente (padrão) ou via introspecção (opacos/revogação imediata).

### Etapa 4 e Etapa 5 — Configuração no Identra e variáveis de ambiente
- **Objetivo:** carregar variáveis obrigatórias na inicialização e falhar rápido (*fail-fast*) se \`IDENTRA_ISSUER\`, \`API_AUDIENCE\` ou \`API_PUBLIC_ORIGIN\` estiverem ausentes ou divergirem do discovery.

${fromExample('go-resource-server/.env.example', undefined, 'Referência de variáveis (valores fictícios de dev em `examples/go-resource-server/.env.example`):')}

${fromExample('go-resource-server/dotenv.go', undefined, 'Referência auxiliar de leitura de `.env` (`examples/go-resource-server/dotenv.go`):')}

${fromSlice('go-resource-server/main.go', /^func writeJSON\(/, undefined, 'Referência de helpers `writeJSON`, `mustEnv`, `envOr` (`examples/go-resource-server/main.go`):')}

### Etapa 6 — Seleção das bibliotecas
- Utilize a biblioteca JOSE já presente ou consolidada na linguagem do projeto (conforme seção anterior), mantendo o código do exemplo Go como especificação exata das regras de validação.

### Etapa 7 — Tipos, constantes e estruturas
- **Objetivo:** definir configuração do validador, representação do chamador autenticado (\`Principal\`), erro tipado (\`AuthError\`) e constantes de janela temporal (\`clockSkew = 5s\`, \`proofLifetime = 60s\`). Em recursos protegidos, falhas de token/prova respondem \`401\` com \`WWW-Authenticate\` (e indisponibilidade de infraestrutura/JWKS/replay responde \`503\`; \`400\` aplica-se apenas a erro estrutural fora da camada de desafio \`DPoP\`).

${fromSlice('go-resource-server/auth/validator.go', /^\/\/ Config tells the validator/, /^\/\/ #region validate/, 'Referência de `Config`, `Principal`, `HasScope`, `AuthError`, `clockSkew`, `proofLifetime` (`examples/go-resource-server/auth/validator.go`):')}

${fromSlice('go-resource-server/auth/validator.go', /^type jwtHeader struct/, /^\/\/ #region proof/, 'Referência de `jwtHeader`, `accessClaims`, `audience`, `verifyJWT`, `parseES256` (`examples/go-resource-server/auth/validator.go`):')}

${fromSlice('go-resource-server/auth/validator.go', /^type publicJWK struct/, /^\/\/ #region replay/, 'Referência de `publicJWK` e `thumbprint` (`examples/go-resource-server/auth/validator.go`):')}

### Etapa 8 — Discovery OpenID Connect
- **Objetivo:** consultar \`{emissor}/.well-known/openid-configuration\` na inicialização (ou sob demanda com cache), validar \`doc.issuer === issuerConfigurado\` e extrair \`jwks_uri\` (e, somente se usar modo opaco/introspecção, também \`introspection_endpoint\`).

${fromExample('go-resource-server/auth/jwks.go', 'discovery')}

### Etapa 9 e Etapa 10 — Obtenção, parse e cache/rotação de chaves públicas (JWKS)
- **Objetivo:** obter as chaves ECDSA P-256 de \`jwks_uri\`, validar que cada ponto \`(x, y)\` pertence à curva P-256 e fazer cache por \`kid\`.

${fromSlice('go-resource-server/auth/jwks.go', /^var b64 = /, undefined, 'Referência de `b64` e `parseP256` (`examples/go-resource-server/auth/jwks.go`):')}

${fromExample('go-resource-server/auth/jwks.go', 'jwks')}

> **Requisitos de produção para JWKS (limitações didáticas do exemplo acima):**
> 1. **Atualização periódica (TTL):** o exemplo só recarrega o JWKS quando vê um \`kid\` desconhecido; se uma chave for removida/revogada no Identra, um \`kid\` já em cache continuaria aceito até o reinício do processo. Em produção, combine recarga por \`kid\` desconhecido (com cooldown mínimo, ex. 30 s, contra amplificação) com um **TTL máximo de cache** (ex.: 5 a 15 minutos) para refletir remoções/rotações.
> 2. **Não segurar lock durante I/O de rede:** use *singleflight* ou libere o mutex durante \`HTTP GET\` para não travar requisições concorrentes com chaves já em cache.
> 3. **Não aplicar cooldown após falha transitória:** o exemplo atualiza \`j.fetched\` antes da chamada HTTP; em produção, atualize o timestamp de cooldown apenas após resposta bem-sucedida (ou use backoff curto em falha).
> 4. **Indisponibilidade do Identra:** se o JWKS já estiver em cache válido, continue validando tokens normalmente; se não houver chave disponível por erro de rede/5xx ao consultar o Identra, responda **\`503 temporarily_unavailable\`** (e não \`401 invalid_token\`, que faria o cliente deslogar o usuário).

### Etapa 11 e Etapa 12 — Validação do access token e das claims (RFC 9068)
- **Objetivo:** exigir exatamente um cabeçalho \`Authorization: DPoP <token>\` (recusando \`Bearer\`), verificar assinatura \`ES256\` via JWKS, exigir \`typ: at+jwt\` e conferir todas as claims.

${fromExample('go-resource-server/auth/validator.go', 'validate')}

#### Checklist obrigatório de validação de claims (incluindo endurecimentos de produção)

| Claim / Campo | Regra obrigatória | Observação de produção |
|---|---|---|
| \`Authorization\` | Único header, esquema \`DPoP\` | Sempre recusar \`Bearer\` e múltiplos headers. |
| \`alg\` | Exatamente \`ES256\` | Nunca aceitar \`none\`, \`HS256\`, \`RS256\` ou algoritmo derivado da chave. |
| \`typ\` | \`at+jwt\` (case-insensitive) | Impede aceitar ID token (\`JWT\`) ou logout token (\`logout+jwt\`). |
| \`iss\` | Igualdade exata com \`IDENTRA_ISSUER\` | Impede aceitar token de outro domínio ou ambiente. |
| \`aud\` | Contém \`API_AUDIENCE\` | Aceite \`aud\` como string ou array de strings. |
| \`sub\` | **Obrigatório e não vazio** | *(Não checado no exemplo didático; exigir em produção!)* Chave externa do sujeito. |
| \`exp\` / \`nbf\` / \`iat\` | \`exp > 0\` e \`now <= exp + 5s\`; \`nbf\` (se presente) \`<= now + 5s\`; \`iat > 0\`, \`iat <= now + 5s\` e \`iat <= exp\` | RFC 9068 §2.2 exige \`exp\`, \`iat\`, \`jti\`, \`sub\`, \`iss\`, \`aud\`, \`client_id\`. |
| \`jti\` | **Obrigatório e não vazio** | Identificador único do token (útil para auditoria e correlação). |
| \`client_id\` | **Obrigatório e não vazio** (presença) + restrição opcional via \`API_ALLOWED_CLIENTS\` | Diferencie presença obrigatória de \`client_id\` (sempre checar) de lista branca de clientes (opcional conforme arquitetura). |
| \`cnf.jkt\` | Presente (43 chars base64url) | Vínculo DPoP obrigatório no Identra. |
| **Usuário humano vs conta de serviço** | Tokens de usuário têm \`sub\` = UUID do usuário (\`sub != client_id\`) e trazem \`auth_time\`; tokens de conta de serviço têm \`sub == client_id\`, \`aud = ["{emissor}/api/v1"]\` e não trazem \`auth_time\`. | Se a rota exige usuário humano, valide que não é um token M2M (além de \`aud\` já separar a API de gerenciamento). |
| \`auth_time\` *(opcional)* | Instante do login original (preservado no refresh) | Em operações sensíveis que exijam login recente, compare \`now - auth_time > maxAge\` e responda \`401\` com \`WWW-Authenticate: DPoP error="insufficient_user_authentication", max_age="<N>", algs="ES256"\` (padrão RFC 9470 para a SPA reautenticar com \`max_age\`/\`prompt=login\`). |

### Etapa 13 — Validação da prova DPoP
- **Objetivo:** validar o cabeçalho único \`DPoP\` (<= 8 KiB) em toda requisição autenticada.

${fromExample('go-resource-server/auth/validator.go', 'proof')}

- **Validação estrita de cabeçalho/JWK e normalização em produção:** compare \`typ\` de forma case-insensitive (\`strings.EqualFold(h.Typ, "dpop+jwt")\`, conforme RFC 9449; o exemplo usa \`!=\`); rejeite \`kid\`, \`jku\`, \`x5u\`, \`x5c\`, \`crit\` e \`b64\` no cabeçalho JWS da prova e rejeite material privado (\`d\`) ou campos desconhecidos na \`jwk\` embutida (aceite \`kty: "EC"\`, \`crv: "P-256"\`, \`x\`, \`y\` de 32 bytes em ponto válido da curva). Normalize tanto a URL pública esperada quanto \`claims.HTU\` segundo RFC 9449 §4.2 (esquema e host em minúsculas, sem porta padrão \`:443\`/\`:80\`, sem query/fragmento) antes de comparar.
- **Comparação em tempo constante:** compare \`thumbprint(proofJWK)\` com \`cnf.jkt\` e \`base64url(SHA256(accessToken))\` com \`ath\` em tempo constante.

### Etapa 14 — Proteção contra replay (\`jti\`)
- **Objetivo:** garantir uso único da chave composta \`(cnf.jkt, jti)\` até \`iat + 60s + 2*5s\`.

${fromExample('go-resource-server/auth/validator.go', 'replay')}

> **Limitações do \`MemoryReplayStore\` e requisitos de produção:**
> - \`MemoryReplayStore\` funciona **apenas em instância única** (desenvolvimento ou teste), tem varredura O(N) e não limita tamanho em memória.
> - Com **múltiplas réplicas**, implemente \`ReplayStore\` sobre armazenamento compartilhado já existente na infraestrutura (por exemplo: Redis \`SET key 1 PX ttl NX\`, tabela PostgreSQL \`INSERT ... ON CONFLICT DO NOTHING\` com índice único e limpeza periódica, ou equivalente compatível — não é obrigatório adotar Redis especificamente).
> - **Atomicidade:** a verificação e gravação do \`jti\` precisam ser atômicas (nunca faça \`GET\` seguido de \`SET\`).
> - **Indisponibilidade do replay store (*fail-closed*):** o método \`FirstUse\` em produção deve retornar \`(firstUse bool, err error)\`. Se o armazenamento de replay falhar, **recuse a requisição com \`503 temporarily_unavailable\`** (nunca faça *fail-open* permitindo replay, nem responda \`401 invalid_dpop_proof\` enganoso).

### Etapa 15 e Etapa 16 — Representação da identidade e middleware de autenticação
- **Objetivo:** injetar o \`Principal\` no contexto da requisição e responder \`401\`/\`403\` com cabeçalhos \`WWW-Authenticate\` padronizados.

${fromSlice('go-resource-server/auth/middleware.go', /^type principalKey struct/, /^\/\/ #region middleware/, 'Referência de `principalKey` e `PrincipalFrom` (`examples/go-resource-server/auth/middleware.go`):')}

${fromExample('go-resource-server/auth/middleware.go', 'middleware')}

${fromSlice('go-resource-server/auth/middleware.go', /^func writeJSON\(/, undefined, 'Referência de `writeJSON` (`examples/go-resource-server/auth/middleware.go`):')}

> **Segurança em respostas de erro e logs (limitações didáticas do exemplo acima):**
> - **Sanitize \`WWW-Authenticate\` e corpo de erro:** não interpole mensagens internas brutas (como erros de DNS/HTTP do JWKS ou texto com aspas não escapadas) em \`error_description\`. Retorne mensagens fixas e seguras ao cliente e registre o detalhe técnico nos logs estruturados.
> - **Proteção de logs:** nunca registre valores de \`Authorization\`, \`DPoP\`, tokens completos, \`refresh_token\` ou query strings contendo PII/e-mails em logs. Registre apenas metadados seguros (\`sub\`, \`client_id\`, \`jti\`, código de erro, correlation ID).
> - **Nunca retorne \`p.Claims\` cru ao frontend:** o handler \`me\` do exemplo abaixo exibe \`p.Claims\` apenas para fins didáticos; em produção, retorne apenas os campos de contrato necessários ao cliente.

### Etapa 17 — Autenticação vs Autorização de negócio (MUITO IMPORTANTE)

**Autenticação** (feita pelo Identra + middleware DPoP) responde **quem** é o chamador (\`401\` se falhar). **Autorização** responde **o que** esse chamador pode fazer (\`403\` se falhar). O Identra centraliza a autenticação; **cada aplicação consumidora pode — e frequentemente deve — manter suas próprias regras de autorização de negócio localmente.** Não presuma que todas as roles e permissões precisam ser cadastradas no Identra.

#### Modelos de autorização suportados

| Modelo | Como funciona | Quando adotar |
|---|---|---|
| **Baseado em escopos** | A API verifica \`p.HasScope("orders:read")\` a partir da claim \`scope\` do access token. | APIs orientadas a capacidades técnicas/delegadas por aplicação cliente. |
| **Autorização local (roles e policies)** | O token identifica o sujeito \`(iss, sub)\`; a API carrega o usuário local e aplica suas roles, perfis, tenants e policies já existentes no banco de dados. | Aplicações de negócio existentes que já possuem RBAC/ABAC/permissões locais. |
| **Híbrido** | Escopos no token limitam o que a aplicação cliente pode pedir; roles e policies locais decidem o que o usuário autenticado pode fazer no domínio de negócio. | Cenário mais comum em sistemas corporativos maduros. |

**Instrução ao agente:** identifique o modelo já utilizado na API e **preserve-o**.

#### Vinculação da identidade externa ao usuário local
1. **Chave externa estável:** vincule o usuário do Identra ao usuário local usando o par composto **\`(issuer, subject)\`** (\`iss\` + \`sub\`, UUID imutável do Identra).
2. **Preserve o identificador interno da aplicação:** mantenha a chave primária local (\`users.id\`) e todas as chaves estrangeiras/relacionamentos existentes. Não substitua o ID interno pelo \`sub\` em sistemas já em produção.
3. **Nunca vincule contas automaticamente apenas por coincidência de e-mail:** e-mails podem mudar, não estar verificados (\`email_verified: false\` em domínios cujo login não é e-mail) ou pertencer a contas distintas em cenários de migração. Vínculo por e-mail sem verificação/confirmação explícita cria vulnerabilidade de tomada de conta (*account takeover*).
4. **Usuários locais ativos e inativos:** após resolver o usuário local a partir de \`(iss, sub)\`, verifique se ele está ativo/habilitado na aplicação. Se estiver desativado ou bloqueado localmente, responda **\`403 Forbidden\`** (erro de autorização local, **sem** \`error="invalid_token"\`, para a SPA não tentar renovar em loop).
5. **Estratégias de provisionamento e primeiro acesso (NÃO invente — confirme com o código ou com o desenvolvedor):**
   - **Provisionamento prévio:** apenas usuários previamente cadastrados/vinculados na aplicação têm acesso; primeiro acesso sem vínculo retorna \`403\` (ou fluxo orientado pela regra de negócio).
   - **Provisionamento automático (JIT):** no primeiro acesso válido, cria-se o registro local com perfil mínimo padrão (ex.: role básica sem privilégios administrativos), vinculado a \`(iss, sub)\`. **Atenção:** \`name\` e \`email\` **não** vêm no access token por padrão — se a tabela local exigir esses campos no JIT, habilite **Incluir declarações padrão no token de acesso** no console ou aceite criação mínima/complementada pelo frontend via \`/userinfo\`.
   - **Aprovação administrativa:** cria-se registro em estado \`pendente\` aguardando liberação de administrador local (\`403\` até aprovação).
6. **Carregamento de roles e policies:** resolva usuário local + roles/permissões em um middleware/serviço após a autenticação DPoP e disponibilize o contexto de negócio aos handlers.
7. **Endpoint de usuário autenticado (ex.: \`GET /api/me\`), quando aplicável:** só crie ou adapte se fizer parte dos requisitos/contratos da aplicação, expondo apenas os dados de perfil e permissões necessários à UI (sem vazar claims internas do JWT).

### Etapa 18 — Proteção dos endpoints e modo opcional de tokens opacos/introspecção

${fromExample('go-resource-server/main.go', 'main')}

${fromExample('go-resource-server/main.go', 'handlers')}

#### Tokens opacos e introspecção (\`/introspect\`) — fluxo separado

Use este fluxo **somente** se os clientes emitirem tokens opacos ou se a API exigir revogação imediata antes da expiração do JWT (lembrando: JWTs validados localmente continuam aceitos até \`exp\`, no máximo 15 min):

1. Extraia \`introspection_endpoint\` do documento de Discovery (Etapa 8) e chame \`POST {introspection_endpoint}\` (\`application/x-www-form-urlencoded\`) com \`token=<access_token>\`, \`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\` e \`client_assertion=<JWT ES256, typ: client-authentication+jwt, kid: client_auth, iss=sub=client_id, aud=emissor, exp-iat<=60s, jti único>\` assinado pela chave privada PKCS#8 PEM \`client_auth\`. **Não** requer cabeçalho \`DPoP\` no \`/introspect\`.
2. Exija \`active === true\`, \`token_type === "DPoP"\`, \`aud\` contendo \`API_AUDIENCE\`, \`sub\` não vazio e \`cnf.jkt\` presente. Em indisponibilidade, timeout, \`429\` ou \`5xx\` do \`/introspect\`, responda **\`503 temporarily_unavailable\`** (*fail-closed*, sem devolver \`401\` enganoso).
3. Valide a prova DPoP da requisição recebida contra \`cnf.jkt\` exatamente como nas Etapas 13 e 14.
4. **Limitações reais do \`/introspect\` no Identra:**
   - Retorna \`{"active": false}\` se a API chamadora não for a emissora nem estiver em \`aud\`;
   - **Não resolve tokens de conta de serviço (\`client_credentials\`)** nem refresh tokens (retorna \`{"active": false}\`);
   - Campos retornados quando ativo: \`active\`, \`sub\`, \`client_id\`, \`token_type\`, \`scope\`, \`aud\`, \`exp\`, \`iat\`, \`auth_time\`, \`jti\`, \`cnf.jkt\` (não retorna \`iss\`, \`nbf\`, \`acr\`, \`amr\`).
5. **Efeito de cache na introspecção:** se a API fizer cache curto do resultado de introspecção (ex.: 5–30 s), revogações só serão percebidas após o vencimento desse cache.

### Etapa 19 — Configuração de CORS
- **Objetivo:** quando a API é chamada por uma SPA de outra origem, permitir os cabeçalhos \`Authorization\`, \`DPoP\` e \`Content-Type\` e expor \`WWW-Authenticate\` (e \`DPoP-Nonce\`, se aplicável). Não habilite \`Access-Control-Allow-Credentials: true\` para DPoP, nem use wildcard \`*\` quando restringir origens.

${fromExample('go-resource-server/main.go', 'cors')}

### Etapa 20 — Configuração de proxy reverso e reconstrução da URL pública (\`htu\`)
- **Regra obrigatória (RFC 9449 §4.2 e §4.3):** o cliente assina o \`htu\` com a **URL pública externa** que chamou (esquema e host em minúsculas, sem porta padrão \`:443\`/\`:80\`, sem query string nem fragmento). Atrás de proxy reverso (Caddy, Nginx, Envoy, API Gateway, Ingress, Docker), o backend recebe um endereço interno (ex.: \`http://api:8080/orders\`).
- **Nunca confie indiscriminadamente em \`Host\`, \`X-Forwarded-Host\`, \`X-Forwarded-Proto\` ou \`X-Forwarded-Prefix\`** vindos de peers não confiáveis (um atacante poderia forjar cabeçalhos para contornar a validação de \`htu\`). Use configuração estática (\`API_PUBLIC_ORIGIN\` e eventual \`API_PUBLIC_BASE_PATH\`), ou valide cabeçalhos encaminhados apenas de proxies explicitamente confiáveis contra essa origem configurada.
- **Alinhamento por cenário de topologia:**
  - **Comunicação direta:** frontend chama \`https://api.example.com/orders\` → configure \`API_PUBLIC_ORIGIN=https://api.example.com\`.
  - **Proxy reverso sem reescrita de caminho (terminação TLS):** frontend chama \`https://api.example.com/orders\`, backend recebe \`http://api:8080/orders\` → configure \`API_PUBLIC_ORIGIN=https://api.example.com\`.
  - **Proxy / API Gateway com reescrita de caminho:** frontend chama \`https://app.example.com/api/orders\`, proxy remove \`/api\` e backend recebe \`http://api:8080/orders\` → configure \`API_PUBLIC_ORIGIN=https://app.example.com\` e \`API_PUBLIC_BASE_PATH=/api\`, compondo \`expectedHTU = API_PUBLIC_ORIGIN + API_PUBLIC_BASE_PATH + escapedPath\`. (Se o proxy preservar \`/api\` ao encaminhar, deixe \`API_PUBLIC_BASE_PATH\` vazio.)
  - **Proxy de desenvolvimento (ex.: Vite em \`https://localhost:5173\` encaminhando \`/api/*\` para \`http://localhost:38081\`):** alinhe \`API_PUBLIC_ORIGIN\` com o \`htu\` assinado pelo frontend — ou configure \`API_PUBLIC_ORIGIN=https://localhost:5173\` em dev (padrão RFC 9449), ou mantenha \`API_PUBLIC_ORIGIN=http://localhost:38081\` quando a API for compartilhada com clientes diretos (Insomnia/cURL) e configure a mesma origem no cálculo de \`htu\` do frontend.
- Normalize esquema e host em minúsculas e remova portas padrão (\`:443\` em \`https\`, \`:80\` em \`http\`), sem query string nem fragmento, antes de comparar com \`claims.htu\`.

### Etapa 21 — Múltiplas réplicas
- **JWKS:** cache independente em cada réplica (com TTL + reload por \`kid\` desconhecido) é suficiente e evita ponto único de contenção.
- **Replay store DPoP:** **obrigatório** ser compartilhado entre todas as réplicas (caso contrário, uma prova usada na réplica A poderia ser repetida na réplica B).
- **Relógios:** mantenha todas as réplicas sincronizadas via NTP (tolerância de ±5 s).`,

		sharedErrorMatrix('backend'),

		`### Casos de recusa verificados e solução de problemas

| Tentativa recebida pela API | Status e \`WWW-Authenticate\` esperados |
|---|---|
| \`Authorization: Bearer <token>\` | \`401\` \`DPoP error="invalid_token", algs="ES256"\` |
| Cabeçalho \`DPoP\` ausente ou duplicado | \`401\` \`DPoP error="invalid_dpop_proof", algs="ES256"\` |
| Prova reutilizada (\`jti\` repetido) | \`401\` \`DPoP error="invalid_dpop_proof", algs="ES256"\` |
| Prova com \`htu\` divergente (ex.: proxy sem \`API_PUBLIC_ORIGIN\`/prefixo) | \`401\` \`DPoP error="invalid_dpop_proof", algs="ES256"\` |
| Prova sem \`ath\` ou \`ath\` diferente do SHA-256 do token | \`401\` \`DPoP error="invalid_dpop_proof", algs="ES256"\` |
| Prova assinada por chave diferente de \`cnf.jkt\` | \`401\` \`DPoP error="invalid_dpop_proof", algs="ES256"\` |
| Token expirado, assinatura inválida, \`iss\`/\`aud\` errados ou \`typ != at+jwt\` | \`401\` \`DPoP error="invalid_token", algs="ES256"\` |
| Token sem escopo exigido pela rota | \`403\` \`DPoP error="insufficient_scope", scope="<escopo>", algs="ES256"\` |
| Usuário autenticado bloqueado por role/policy local ou inativo | \`403\` JSON de negócio (sem \`invalid_token\`) |
| JWKS ou replay store indisponível | \`503\` \`temporarily_unavailable\` (*fail-closed*) |`,

		`## 5. Testes e critérios de aceite

Crie testes automatizados cobrindo o fluxo feliz e os casos de rejeição (usando chaves P-256 efêmeras geradas em teste, sem depender do Identra ao vivo).

### Checklist de validação (critérios de aceite)

- [ ] Arquitetura, rotas, contratos de API, usuários locais, roles e policies existentes preservados sem regressões.
- [ ] Tipo de integração correto: validação local de JWT implementada **sem** exigir segredos, client confidencial ou conta de serviço (ou introspecção configurada separadamente apenas se exigida).
- [ ] Discovery validado com \`doc.issuer === IDENTRA_ISSUER\`; JWKS em cache com suporte a rotação (\`kid\` desconhecido + cooldown + TTL periódico) e resposta \`503\` se indisponível.
- [ ] \`Authorization: Bearer\` é recusado mesmo com JWT válido; somente \`Authorization: DPoP\` é aceito.
- [ ] Access token validado com \`alg === ES256\`, \`typ === at+jwt\`, \`iss\`, \`aud\`, \`sub\` não vazio, \`exp\`, \`nbf\`, \`iat\`, \`jti\`, \`client_id\` (e \`API_ALLOWED_CLIENTS\` quando configurado) e \`cnf.jkt\`.
- [ ] Prova DPoP validada: cabeçalho único, \`typ: dpop+jwt\`, \`ES256\`, JWK P-256 estrita, thumbprint igual a \`cnf.jkt\`, \`htm\`, \`htu\` sobre URL pública (com suporte a proxy/prefixo), \`iat\` (60 s / ±5 s), \`ath\` e \`jti\` de uso único.
- [ ] Proteção contra replay atomicamente garantida (com interface preparada para store compartilhado *fail-closed* entre múltiplas réplicas).
- [ ] Autorização local preservada; vínculo de identidade usa \`(iss, sub)\` (nunca auto-vínculo somente por e-mail); usuários locais inativos recebem \`403\`.
- [ ] CORS aceita \`Authorization\` e \`DPoP\` e expõe \`WWW-Authenticate\` (quando há SPA em outra origem).
- [ ] Mensagens de erro sanitizadas (sem vazar erros internos no \`WWW-Authenticate\`, sem tokens em logs e sem expor \`p.Claims\` cru desnecessariamente).
- [ ] Testes unitários cobrindo: token válido, \`Bearer\`, \`typ\` errado (ID token), \`iss\` errado, \`aud\` errado, expirado, \`cnf.jkt\` divergente, \`htm\`/\`htu\`/\`ath\` errados, replay de \`jti\`, escopo insuficiente (\`403\`) e autorização local (\`403\`).
- [ ] Build, lint e testes automatizados do projeto executados e passando.`,

		finalReportSection('backend'),
	].join('\n\n---\n\n');
}
