// Shared, single-source-of-truth fragments for the LLM integration playbooks (/docs/llm/*.md).
// Every contract rule here reflects the verified runtime behavior of Identra (ADR-0006, ADR-0008,
// ADR-0009, ADR-0010, ADR-0014, ADR-0017 and source code under internal/ and web/admin/).
import { exampleCode, exampleSlice, type ExampleCode } from '../examples';

export type PlaybookScope = 'frontend' | 'backend' | 'service-account';

/** Formats a fenced code block with a fence longer than any backtick run inside the code. */
export function fencedBlock(lang: string, code: string): string {
	const longest = Math.max(2, ...[...code.matchAll(/`+/g)].map((m) => m[0].length));
	const fence = '`'.repeat(longest + 1);
	return `${fence}${lang}\n${code.trimEnd()}\n${fence}`;
}

/** Formats an extracted example snippet with an explicit reference-origin caption. */
export function codeSnippet(label: string, sample: ExampleCode): string {
	return `_${label}_\n\n${fencedBlock(sample.lang, sample.code)}`;
}

/** Shortcut to render a full file or #region from examples/. */
export function fromExample(file: string, region?: string, label?: string): string {
	const caption = label ?? `Referência (\`examples/${file}\`${region ? `, trecho \`${region}\`` : ''}):`;
	return codeSnippet(caption, exampleCode(file, region));
}

/** Shortcut to render an inclusive line slice from examples/. */
export function fromSlice(file: string, start: RegExp, end?: RegExp, label?: string): string {
	const caption = label ?? `Referência (\`examples/${file}\`):`;
	return codeSnippet(caption, exampleSlice(file, start, end));
}

/** Common opening instructions for any code agent (§6.2). */
export function agentInstructions(referenceLanguage: string): string {
	return `## Instruções iniciais para o agente

Antes de alterar qualquer arquivo do projeto consumidor, siga rigorosamente estas diretrizes:

1. **Analise o projeto existente por completo** antes de escrever código.
2. **Identifique linguagem, framework e arquitetura** (monólito, camadas, BFF, SPA, SSR, modular, etc.).
3. **Identifique o mecanismo atual de autenticação** (se houver: outro IdP, JWT próprio, sessão/cookie, ou nenhum).
4. **Identifique o mecanismo atual de autorização** (escopos, roles, permissões/policies locais, RBAC/ABAC).
5. **Identifique padrões de código e organização** (estrutura de pastas, DI, middlewares, interceptors HTTP, tratamento de erros, convenções de nomenclatura).
6. **Identifique bibliotecas e dependências existentes** no projeto (e verifique compatibilidade real antes de reutilizar ou adicionar novas).
7. **Identifique como configurações e segredos são gerenciados** (\`.env\`, arquivos de config, variáveis de ambiente, secret manager).
8. **Identifique a estrutura de testes automatizados existente** (unitários, integração, E2E) e os comandos de build/lint/test.
9. **Preserve integralmente regras de negócio e contratos existentes** (rotas, payloads, banco de dados, relacionamentos, UX).
10. **Adapte os exemplos à tecnologia encontrada.** Os exemplos neste documento estão em **${referenceLanguage}** apenas como referência executável do protocolo. **Não** migre a linguagem do projeto, **não** troque o framework e **não** abandone a arquitetura atual para copiar o exemplo literalmente.
11. **Evite dependências e abstrações desnecessárias.** Prefira bibliotecas consolidadas e auditadas para criptografia/JOSE/OIDC quando compatíveis com o perfil do Identra (evite reimplementar criptografia manualmente se houver biblioteca compatível no ecossistema), mas **nunca** presuma que uma biblioteca é compatível apenas porque declara suporte a OAuth 2.0 ou OIDC.
12. **Evite regressões:** execute os testes existentes antes e depois das mudanças.
13. **Não invente configurações, endpoints ou funcionalidades** que não estejam documentadas aqui nem descobertas via \`/.well-known/openid-configuration\`.
14. **Pergunte ao desenvolvedor somente o que não puder ser determinado pelo código do projeto** (valores reais de ambiente e decisões de negócio pendentes). Nunca use os valores fictícios deste documento (\`acme\`, \`acme-web\`, \`acme-api\`, \`acme-sync\`, \`sso.example.com\`, \`ana@example.com\`, \`https://localhost:5173\`) como valores definitivos em produção.`;
}

/** Shared Identra strict protocol invariants (§4 & §11). */
export function identraStrictProfile(scope: PlaybookScope): string {
	const common = [
		'- **Emissor (Issuer):** `https://<host-identra>/realms/<slug>` (sem barra final). Leia todos os endpoints via `GET {emissor}/.well-known/openid-configuration` e valide que `discovery.issuer === emissorConfigurado` (comparação exata de string).',
		'- **Algoritmo único (requisito específico do Identra):** exclusivamente **ES256** (ECDSA P-256 com SHA-256) para ID tokens, access tokens JWT, provas DPoP e asserções `private_key_jwt`. RS256, HS256, ES384, ES512 e EdDSA não são aceitos.',
		'- **Tokens sempre DPoP (RFC 9449 — obrigatório no Identra):** todo access token tem `token_type: "DPoP"` e claim `cnf.jkt` (thumbprint RFC 7638 da chave pública do cliente). `Authorization: Bearer` é sempre recusado.',
		'- **Sem `client_secret`:** o Identra não possui segredo compartilhado (`client_secret_basic` e `client_secret_post` não existem).',
		'- **Relógio e janelas temporais:** provas DPoP, asserções e assinaturas valem por no máximo **60 s** com tolerância de relógio de **±5 s**. Sincronize os servidores via NTP.',
		'- **Limite de taxa e *fail-closed*:** endpoints respondem `429` com cabeçalho `Retry-After` dinâmico em segundos; indisponibilidade da persistência de segurança responde `503 temporarily_unavailable`.',
	];

	const extra: Record<PlaybookScope, string[]> = {
		frontend: [
			'- **PKCE S256 e `dpop_jkt` obrigatórios no `/authorize`:** sem ambos, o Identra devolve `invalid_request`.',
			'- **`use_dpop_nonce` obrigatório no `/token`:** a primeira requisição sem nonce atual responde `400 {"error":"use_dpop_nonce"}` com cabeçalho `DPoP-Nonce` (válido por 60 s por chave/domínio). Repita **uma única vez** com nova prova contendo o nonce.',
			'- **HTTPS obrigatório em `redirect_uri` de aplicações públicas:** inclusive em `localhost` (`http://localhost` é rejeitado no `/authorize` para clientes públicos).',
			'- **Vínculo de navegador (`identra_login_binding`) e COOP:** o `/authorize` grava cookie `HttpOnly` (`SameSite=Lax`, 10 min) no domínio do Identra e envia `Cross-Origin-Opener-Policy: same-origin`. Use redirecionamento de janela inteira (não popup dependente de `window.opener`).',
			'- **O que o Identra NÃO implementa:** `request`/`request_uri` (PAR), fluxo implícito, ROPC (`password`), `prompt=create`/`select_account`, nem `acr_values` no `/authorize`.',
		],
		backend: [
			'- **Perfil do Access Token JWT (RFC 9068):** cabeçalho `alg: "ES256"`, `typ: "at+jwt"`, `kid`; payload com `iss`, `sub`, `aud` (`[client_id, ...audiencias_adicionais]`), `exp`, `iat`, `nbf`, `jti`, `client_id`, `scope`, `cnf: {"jkt": "..."}` e `auth_time` (em tokens de usuário). `amr` e `acr` **não** são emitidos no access token.',
			'- **Contas de serviço (`client_credentials`) no Identra atual:** existem **exclusivamente** para a API de gerenciamento do domínio (`aud: ["{emissor}/api/v1"]`, `sub == client_id`). O Identra não emite tokens `client_credentials` com audiências arbitrárias de APIs de negócio.',
			'- **Validação local vs introspecção:** APIs que validam JWT localmente usam **apenas** as chaves públicas do JWKS (`{emissor}/jwks`) — não precisam de credenciais privadas nem de conta de serviço. Introspecção (`POST /introspect`) exige cliente confidencial com `private_key_jwt` e resolve apenas tokens de usuário.',
			'- **Step-Up / autenticação recente:** o Identra **não** implementa RFC 9470 (`acr_values` / `insufficient_user_authentication`) nativamente, mas emite `auth_time` no access token JWT e no `/introspect` (preservado no refresh) e suporta `max_age` e `prompt=login` no `/authorize`. A API pode verificar `auth_time` e responder `401` com desafio RFC 9470 (`insufficient_user_authentication`) para a SPA reautenticar via `max_age`/`prompt=login`.',
		],
		'service-account': [
			'- **Três chaves ECDSA P-256 distintas:** `client_auth` (registrada no console), `http_signature` (registrada no console) e chave DPoP (efêmera, nunca registrada). Reutilizar a mesma chave em duas finalidades é recusado.',
			'- **`private_key_jwt` estrito (RFC 7523 / RFC 10070):** cabeçalho `alg: "ES256"`, `typ: "client-authentication+jwt"`, `kid`; payload `iss = sub = client_id`, **`aud` igual ao emissor** (nunca a URL `/token`), `exp - iat <= 60s`, `jti` de uso único (gere nova asserção em cada retry, inclusive após `use_dpop_nonce`).',
			'- **HTTP Message Signatures (RFC 9421) + Content-Digest (RFC 9530):** obrigatórias em toda chamada à API `{emissor}/api/v1` (inclusive `GET`), com `alg="ecdsa-p256-sha256"`, `tag="identra-management"`, `expires - created <= 60s`, `nonce` de uso único. Rotas sem corpo proíbem corpo, `Transfer-Encoding` e `Content-Digest`.',
			'- **Sem CORS e sem introspecção de token M2M:** a API de gerenciamento é exclusivamente server-to-server (sem cabeçalhos CORS) e tokens `client_credentials` não são introspectáveis nem possuem refresh/ID token.',
		],
	};

	return ['## Requisitos obrigatórios do Identra (não negociáveis)', '', ...common, ...extra[scope]].join('\n');
}

/** Shared cross-flow HTTP error & challenge matrix (§11), scoped cleanly per flow. */
export function sharedErrorMatrix(perspective: PlaybookScope): string {
	const intro =
		perspective === 'frontend'
			? 'Nunca trate qualquer `401` como motivo automático para renovar o token. Inspecione o status HTTP, o cabeçalho `WWW-Authenticate` e o corpo da resposta:'
			: perspective === 'backend'
				? 'Emita códigos HTTP e desafios `WWW-Authenticate` consistentes com este contrato para que clientes SPA não entrem em loops de renovação ou reautenticação:'
				: 'Inspecione o status HTTP, o cabeçalho `WWW-Authenticate` (`realm="identra-management"`) e o corpo RFC 9457 / OAuth para agir corretamente sem criar loops:';

	const header = ['| Resposta / Desafio | Origem | Comportamento esperado |', '|---|---|---|'];

	if (perspective === 'service-account') {
		return [
			'## Matriz compartilhada de erros e desafios HTTP',
			'',
			intro,
			'',
			...header,
			'| `400 use_dpop_nonce` + `DPoP-Nonce` | Identra (`/token`) | Salvar o novo `DPoP-Nonce` (se presente) e repetir **uma única vez** com **nova** asserção `private_key_jwt` e **nova** prova DPoP. |',
			'| `401 invalid_client` | Identra (`/token`) | Asserção `private_key_jwt` recusada (`kid` desconhecido/revogado, `typ != client-authentication+jwt`, `aud != emissor`, `jti` repetido ou relógio fora). **Não repetir em loop**; corrigir credenciais/relógio. |',
			'| `400 invalid_scope` | Identra (`/token`) | Permissão `identra:*` solicitada não está concedida à conta de serviço no console. |',
			'| `401` `WWW-Authenticate: DPoP realm="identra-management", error="invalid_token"` | API de gerenciamento | Token expirado, revogado ou conta de serviço desativada. Descartar token em cache; tentar **no máximo 1 retry** com novo token + nova prova DPoP + nova assinatura RFC 9421 (se a conta foi desativada, o `/token` também falhará). |',
			'| `401` `WWW-Authenticate: DPoP realm="identra-management", error="invalid_dpop_proof"` | Identra / Gestão | Prova DPoP malformada, `jti` reutilizado, `htm`/`htu`/`ath` incorretos ou chave divergente de `cnf.jkt`. **Não renovar token**; corrigir geração da prova. |',
			'| `401` `WWW-Authenticate: DPoP realm="identra-management", error="invalid_request"` (`detail: "Valid HTTP message signature required"`) | API de gerenciamento | Assinatura RFC 9421 inválida, `Content-Digest` divergente, `keyid` errado ou `nonce` reutilizado. **Não renovar token**; corrigir montagem da assinatura. |',
			'| `403` `WWW-Authenticate: DPoP error="insufficient_scope", scope="..."` | API de gerenciamento | Permissão `identra:*` ausente no token ou revogada no console. **Não repetir**; solicitar habilitação da permissão ao administrador. |',
			'| `429` + cabeçalho `Retry-After` | Identra / Gestão | Limite de taxa excedido (`temporarily_unavailable` em `/token` ou `rate_limited` em `/api/v1`). Aguardar pelo menos `Retry-After` segundos antes de tentar novamente (reusando `Idempotency-Key` com novos `jti`/`nonce` em criações). |',
			'| `503` (`temporarily_unavailable`) | Identra / Gestão | Prazo de 20 s excedido ou persistência/rate-limit indisponível (*fail-closed*; nada gravado para idempotência). Aplicar backoff exponencial limitado (reusando `Idempotency-Key` com novos `jti`/`nonce`). |',
		].join('\n');
	}

	return [
		'## Matriz compartilhada de erros e desafios HTTP',
		'',
		intro,
		'',
		...header,
		'| `400 use_dpop_nonce` + `DPoP-Nonce` | Identra (`/token`) | Salvar o novo `DPoP-Nonce` e repetir **uma única vez** com nova prova DPoP (e nova `client_assertion`, se confidencial). |',
		'| `400 invalid_grant` | Identra (`/token`) | `code` ou `refresh_token` inválido, expirado, reutilizado (família revogada) ou sessão encerrada. Limpar sessão local e iniciar novo login. |',
		'| `401` `WWW-Authenticate: DPoP error="invalid_token"` | API / `/userinfo` | Token ausente, expirado, revogado ou `aud` incorreta. Avaliar renovação única (se houver `refresh_token` e a requisição puder ser repetida com segurança); se falhar, exigir novo login. |',
		'| `401` `WWW-Authenticate: DPoP error="invalid_dpop_proof"` | Identra / API | Prova ausente, reutilizada (`jti`), chave incorreta (`cnf.jkt`), `htm`/`htu`/`ath` incorretos ou relógio desalinhado. **Não renovar token automaticamente** — é defeito técnico na geração/validação da prova; registrar diagnóstico e falhar. |',
		'| `401` `WWW-Authenticate: DPoP error="insufficient_user_authentication"` | API consumidora (padrão RFC 9470 sobre `auth_time`) | Autenticação do usuário antiga demais para operação sensível. **Não tentar refresh token** (o refresh preserva `auth_time`). Redirecionar ao `/authorize` com `max_age` ou `prompt=login`. (Nota: o Identra não suporta `acr_values`.) |',
		'| `403` `WWW-Authenticate: DPoP error="insufficient_scope"` | API | Token válido, porém sem o escopo exigido. **Não renovar nem repetir.** Informar falta de permissão. |',
		'| `403` sem `insufficient_scope` (autorização local) | API consumidora | Usuário autenticado, porém bloqueado por role, policy ou regra de negócio local (ou usuário local inativo). **Não renovar nem fazer logout.** Exibir acesso negado. |',
		'| `429` + cabeçalho `Retry-After` | Identra / API | Limite de taxa excedido (`temporarily_unavailable` em OIDC). Aguardar pelo menos `Retry-After` segundos antes de tentar novamente (respeitando idempotência). |',
		'| `503` (`temporarily_unavailable`) | Identra / API | Indisponibilidade temporária (ex.: persistência em modo *fail-closed*, JWKS ou replay store indisponível). **Não descartar sessão do usuário**; aplicar backoff exponencial limitado ou informar indisponibilidade temporária. |',
	].join('\n');
}

/** Shared migration guidance (§10), tailored to frontend or backend without off-topic boilerplate. */
export function migrationSection(target: 'frontend' | 'backend'): string {
	if (target === 'frontend') {
		return [
			'## Migração de aplicações existentes',
			'',
			'Se a SPA já possui autenticação própria ou utiliza outro provedor de identidade (Keycloak, Auth0, Cognito, Firebase Auth, login próprio), siga esta sequência segura:',
			'',
			'1. **Inventariar antes de alterar:** mapeie o SDK/provedor anterior, interceptors de `Authorization: Bearer`, storages (`localStorage`/`sessionStorage`/cookies), guards de rota, telas locais de login/cadastro/esqueci-senha, variáveis de ambiente e testes afetados.',
			'2. **Telas de autenticação:** no Identra, login, cadastro, MFA, consentimento, recuperação de senha e página da conta (`{emissor}/account`, acessível via link direto) são servidos pelo próprio Identra. Remova ou desative formulários locais de senha somente após confirmar que nenhuma rota legada depende deles.',
			'3. **Substituição de `Bearer` por `DPoP`:** toda chamada a APIs protegidas pelo Identra deve enviar `Authorization: DPoP <token>` + cabeçalho `DPoP: <prova nova>`. Alinhe a virada com o backend para evitar quebrar clientes ativos.',
			'4. **Atualizar configurações por ambiente:** separe desenvolvimento, homologação e produção com emissores distintos.',
			'5. **Validar regressão e remoção segura:** só remova pacotes e código do provedor anterior depois que login, callback, renovação, chamadas de API, logout, múltiplas abas e testes de regressão estiverem aprovados. Documente como reverter a configuração em caso de rollback.',
		].join('\n');
	}

	return [
		'## Migração de aplicações existentes',
		'',
		'Se a API já possui autenticação própria ou utiliza outro provedor de identidade (Keycloak, Auth0, Cognito, JWT `Bearer` próprio), siga esta sequência segura:',
		'',
		'1. **Inventariar antes de alterar:** mapeie provedor anterior, bibliotecas, middlewares, validadores JWT/sessão, leitura de `Bearer`, claims consumidas (`realm_access.roles`, `permissions`, etc.), chamadores M2M, variáveis de ambiente e testes afetados.',
		'2. **Preservação dos usuários locais, roles e policies:** **nunca** substitua chaves primárias internas (`users.id`), nem remova tabelas/colunas de usuários, senhas legadas, roles ou relacionamentos (`DROP TABLE`/`DROP COLUMN`) sem avaliação de impacto e autorização explícita do desenvolvedor.',
		'3. **Migração de roles/grupos que vinham do JWT anterior:** o Identra **não** possui cadastro nativo de roles/grupos de negócio no console (ele emite `scope`, declarações padrão opt-in e declarações personalizadas mapeadas de atributos do usuário). Se a API antes lia `realm_access.roles` (Keycloak) ou `permissions` (Auth0), mova roles/policies de negócio para o banco local vinculadas a `(iss, sub)` (recomendado) ou mapeie capacidades técnicas via `scope` — confirme a decisão com o desenvolvedor.',
		'4. **Chamadores M2M (`client_credentials`) existentes:** no Identra atual, `client_credentials` é exclusivo para contas de serviço da API de gerenciamento (`aud = ["{emissor}/api/v1"]`). Se a API migrada hoje recebe chamadas serviço-a-serviço de outros backends, sinalize essa limitação ao desenvolvedor para definir a estratégia de autenticação M2M (ex.: mTLS, assinatura própria ou outro mecanismo separado) em vez de prometer `client_credentials` do Identra para a API de negócio.',
		'5. **Estratégia de vinculação de identidades:** adicione referência externa composta por `(issuer, subject)` (ex.: tabela de vínculos ou colunas `auth_issuer` + `auth_subject` com índice único) apontando para o identificador interno existente. **Nunca** vincule contas automaticamente apenas pela coincidência de e-mail (risco de tomada de conta). Para usuários legados já existentes, alinhe o *backfill* prévio do vínculo `(iss, sub)` (ex.: via provisionamento administrativo/conta de serviço) antes da virada.',
		'6. **Convivência temporária (*dual-auth*) e anti-downgrade:** se o desenvolvedor solicitar período de transição aceitando `Bearer` do IdP antigo junto com `DPoP` do Identra, roteie estritamente pelo esquema do cabeçalho: `Authorization: DPoP` → validador Identra; `Authorization: Bearer` → validador legado, **rejeitando explicitamente** no caminho legado qualquer JWT cujo `iss === IDENTRA_ISSUER` ou `typ === at+jwt` (impede downgrade de DPoP para Bearer).',
		'7. **Atualizar configurações por ambiente, testar regressão e documentar rollback:** use emissores distintos por ambiente, valide que rotas públicas, autenticadas e regras de autorização continuam idênticas e documente como reverter variáveis/middleware sem perda de dados locais.',
	].join('\n');
}

/** Shared final report instructions for the consuming agent (§6.7), tailored per flow. */
export function finalReportSection(scope: PlaybookScope): string {
	const pendingExamples: Record<PlaybookScope, string> = {
		frontend:
			'ex.: cadastrar `redirect_uri` HTTPS, `post_logout_redirect_uri`, **Origens permitidas (CORS)** e **Audiências adicionais** no console, ou configurar HTTPS local em desenvolvimento.',
		backend:
			'ex.: adicionar `API_AUDIENCE` em **Audiências adicionais** das aplicações clientes no console, configurar `API_PUBLIC_ORIGIN`/prefixo de proxy e provisionar replay store compartilhado em produção.',
		'service-account':
			'ex.: habilitar **Conta de serviço** e permissões `identra:*` no console, registrar as chaves públicas `client_auth` e `http_signature` em **Gerenciar credenciais** e armazenar chaves privadas em cofre/KMS.',
	};

	const riskExamples: Record<PlaybookScope, string> = {
		frontend:
			'ex.: armazenamento de sessão em `sessionStorage` + necessidade de CSP estrita, estratégia multi-aba adotada ou limitações em navegadores com IndexedDB bloqueado.',
		backend:
			'ex.: replay store em memória mantido apenas para desenvolvimento local, política de provisionamento pendente de definição ou janela de expiração de JWT local frente a revogações.',
		'service-account':
			'ex.: chaves em arquivo local apenas para desenvolvimento, política de rotação de chaves pendente ou limites de taxa da API de gerenciamento (`mgmt.read`/`mgmt.write`).',
	};

	return `## Relatório final esperado do agente

Ao concluir a integração, apresente ao desenvolvedor um relatório objetivo contendo:

1. **Resumo da implementação:** arquitetura adotada e como a integração foi encaixada no projeto existente.
2. **Arquivos alterados e criados:** lista com a responsabilidade de cada arquivo.
3. **Configurações necessárias:** variáveis de ambiente, valores reais ainda pendentes e itens a conferir no console do Identra.
4. **Dependências adicionadas ou removidas:** nome, versão e justificativa (ou confirmação de zero novas dependências).
5. **Testes executados:** comandos rodados (unitários, integração, typecheck, build, E2E).
6. **Resultados obtidos:** resumo factual do que passou.
7. **Testes não executados e motivos:** ex.: testes ao vivo contra Identra sem ambiente/credenciais disponíveis.
8. **Pendências que dependem do desenvolvedor:** ${pendingExamples[scope]}
9. **Riscos e limitações conhecidos:** ${riskExamples[scope]}`;
}
