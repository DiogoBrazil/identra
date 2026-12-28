// Playbook builder for /docs/llm/frontend-spa.md (Frontend SPA integration).
// Single source of truth: code comes directly from examples/spa-typescript/ via examples.ts;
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

export function buildFrontendSpaMarkdown(): string {
	return [
		`# Identra — Guia de Integração Frontend (SPA) para Agentes de Código

## 1. Objetivo da tarefa

Integrar autenticação de usuários e consumo autenticado de APIs em uma aplicação frontend (SPA) utilizando o **Identra** como provedor OpenID Connect (OAuth 2.0 Authorization Code com PKCE S256 e DPoP obrigatório).

### Divisão de responsabilidades

| Componente | Responsabilidade |
|---|---|
| **Identra** | Telas de login, autocadastro, confirmação de e-mail, MFA (TOTP), consentimento, recuperação de senha e página da conta (\`{emissor}/account\`); sessões SSO; emissão, renovação e revogação de tokens; chaves públicas (JWKS). |
| **Frontend (SPA)** | Gerar \`state\`, \`nonce\`, PKCE (S256) e chave DPoP não exportável; redirecionar ao \`/authorize\`; processar callback; trocar \`code\` no \`/token\` (tratando \`use_dpop_nonce\`); validar ID token; gerenciar sessão; consultar \`/userinfo\`; renovar tokens; chamar a API da aplicação com \`Authorization: DPoP\` + prova nova; executar logout sem corrida com route guards. |
| **API da aplicação (backend)** | Validar access token e prova DPoP em cada requisição (incluindo \`htu\` sobre a URL pública) e aplicar autorização de negócio (escopos, roles e policies locais). |

> **Diferenciação técnica:** neste documento estão claramente separados **requisitos obrigatórios do protocolo/Identra**, **configurações opcionais**, **decisões arquiteturais da aplicação consumidora** e **escolhas do código de referência**.`,

		agentInstructions('TypeScript sem bibliotecas de runtime'),

		`### Escolha de bibliotecas OIDC/JOSE e matriz de compatibilidade real

Não assuma compatibilidade apenas porque uma biblioteca declara suporte a OAuth 2.0, OIDC ou "suporte genérico a DPoP". Antes de adotar qualquer biblioteca em produção com o Identra, valide **todos** os requisitos abaixo:

- Authorization Code Flow + PKCE \`S256\` obrigatório;
- \`dpop_jkt\` enviado no \`/authorize\` (RFC 9449 §10);
- Chave DPoP **ES256 (P-256)** não exportável persistida em IndexedDB (com estratégia segura para múltiplas abas);
- JWK no cabeçalho DPoP contendo apenas \`kty\`, \`crv\`, \`x\`, \`y\` (sem \`ext\`, sem \`kid\` no cabeçalho JWS externo);
- Tratamento automático do desafio \`400 use_dpop_nonce\` + leitura de \`DPoP-Nonce\` + retry único com **nova prova** no \`/token\` (troca de \`code\` e \`refresh_token\`);
- Reutilização da **mesma chave DPoP** durante a renovação (\`refresh_token\`) e suporte à rotação de refresh token;
- Geração de provas DPoP para APIs protegidas e \`/userinfo\` com \`Authorization: DPoP <token>\`, \`ath\`, \`htm\` em maiúsculas e \`htu\` sem query string nem fragmento (RFC 9449 §4.2);
- Verificação criptográfica do ID token exclusivamente com \`ES256\` via JWKS (quando exigida pela política de segurança da aplicação).

#### Classificação de compatibilidade (JavaScript / TypeScript)

| Opção / Biblioteca | Versão verificada | Classificação | Resumo objetivo |
|---|---|---|---|
| **WebCrypto nativo (referência em \`examples/spa-typescript/\`)** | Atual do repositório | **Compatibilidade comprovada (ponta a ponta)** | Zero dependências de runtime; atende todos os requisitos do Identra, validada em testes automatizados e E2E contra o servidor. |
| **\`oauth4webapi\` + \`jose\`** | \`oauth4webapi@3.8.9\` + \`jose@5.x/6.x\` | **Compatibilidade parcial (baixo nível — protocolo comprovado)** | O núcleo de protocolo (\`oauth.DPoP\`, \`calculateThumbprint\`, \`isDPoPNonceError\`, \`userInfoRequest\` com \`DPoP\`+\`ath\`, \`protectedResourceRequest\`) e a verificação \`ES256\`/JWKS (\`jose\`) são compatíveis; a aplicação precisa implementar persistência IndexedDB, sessão, serialização de refresh, coordenação de logout e override de \`htu\` atrás de proxy. |
| **\`oidc-client-ts\`** | \`v3.1.0\` a \`v3.5.0\` (código-fonte da \`v3.5.0\` auditado) | **Compatibilidade parcial (requer contornos obrigatórios)** | Funciona no fluxo de autorização/token com DPoP, mas **não** suporta DPoP no \`/userinfo\`, não sanitiza \`htu\`/\`htm\` em \`dpopProof()\` e não verifica assinatura do ID token via JWKS até a \`v3.5.0\`. Veja detalhes abaixo. |
| **Outras bibliotecas/wrappers** (\`react-oidc-context\`, \`angular-auth-oidc-client\`, \`keycloak-js\`, \`@auth0/auth0-spa-js\`, etc.) | — | **Compatibilidade ainda não verificada** | \`react-oidc-context\` herda as limitações do \`oidc-client-ts\`; demais SDKs não foram auditados contra o perfil estrito do Identra — não adote sem validar todo o checklist. |

#### Detalhamento da auditoria do \`oidc-client-ts\` (verificada na v3.1.0–v3.5.0)

> **Escopo de versão:** os achados abaixo foram verificados diretamente no código-fonte público de \`authts/oidc-client-ts@3.5.0\` (DPoP foi introduzido na \`v3.1.0\`). Eles **não** implicam incompatibilidade permanente: versões posteriores podem corrigir essas lacunas.

- **O que funciona (v3.1.0–v3.5.0):**
  - Authorization Code Flow com PKCE \`S256\` habilitado por padrão;
  - Geração de chave ECDSA P-256 não exportável (\`ES256\`) persistida em \`IndexedDbDPoPStore\`, com cabeçalho JWK limpo (\`{ crv, kty, x, y }\`, sem \`ext\` nem \`kid\` externo);
  - Envio de \`dpop_jkt\` (RFC 7638) no \`/authorize\` via \`UserManager\` quando configurado com \`dpop: { bind_authorization_code: true, store: new IndexedDbDPoPStore() }\`;
  - Leitura do cabeçalho \`DPoP-Nonce\` (\`ErrorDPoPNonce\`) e repetição automática com nova prova no \`/token\` tanto na troca do \`code\` quanto no \`refresh_token\`;
  - Reutilização da mesma chave DPoP durante a renovação via \`refresh_token\`;
  - Método \`userManager.dpopProof(url, user, httpMethod, nonce)\` com cálculo de \`ath\` (SHA-256 do access token).
- **O que NÃO funciona (verificado até v3.5.0):**
  1. **Integração com \`/userinfo\` (\`loadUserInfo: true\`):** \`UserInfoService\` / \`JsonService.getJson()\` envia \`Authorization: Bearer <token>\` fixo, sem cabeçalho \`DPoP\` nem \`ath\` (issue pública \`authts/oidc-client-ts#2182\`). Como o Identra recusa \`Bearer\`, ativar \`loadUserInfo: true\` faz o callback falhar com \`401\`.
  2. **Normalização de \`htu\` e \`htm\` em \`UserManager.dpopProof()\`:** \`CryptoUtils.generateDPoPProof()\` escreve \`url\` literalmente em \`htu\` (sem remover query string nem fragmento, violando RFC 9449 §4.2) e não converte \`httpMethod\` para maiúsculas.
  3. **Verificação criptográfica da assinatura do ID token via JWKS:** \`ResponseValidator._validateIdTokenAttributes()\` usa apenas \`jwt-decode\` para checar \`sub\`, \`nonce\` (e \`sub\`/\`auth_time\`/\`azp\` no refresh), sem validar assinatura \`ES256\` contra o \`jwks_uri\` nem validar \`alg\`/\`typ\`/\`iss\`/\`aud\`/\`exp\` (apoiando-se na exceção TLS do OIDC Core §3.1.3.7).
- **Limitações operacionais remanescentes (até v3.5.0):**
  - \`DPoPStore\` indexa a chave apenas por \`client_id\` (sem isolamento por \`authority\`/emissor nem por aba);
  - \`UserManager.storeUser(null)\` (executado em \`signoutRedirect()\` **antes** da navegação ao \`end_session_endpoint\`) apaga a chave compartilhada no IndexedDB (derrubando outras abas na mesma origem) e dispara \`userUnloaded\` antes do redirect (risco de corrida com route guards);
  - \`IndexedDbDPoPStore\` não oferece fallback em memória caso o IndexedDB esteja bloqueado;
  - \`revokeTokensOnSignout\` tenta revogar \`access_token\` e \`refresh_token\` por padrão (configure \`revokeTokenTypes: ['refresh_token']\`);
  - Não fornece interceptor HTTP para chamadas à API protegida nem distinção de \`401 invalid_token\` / \`invalid_dpop_proof\` / \`insufficient_user_authentication\`.
- **Implementação complementar obrigatória caso opte por \`oidc-client-ts\` (v3.1.0–v3.5.0):**
  - Manter \`loadUserInfo: false\` e implementar a chamada ao \`/userinfo\` manualmente com \`Authorization: DPoP\` + prova com \`ath\` (e conferência de \`profile.sub === user.profile.sub\`), **ou** ativar **Incluir declarações padrão no ID token** no console se não precisar de \`/userinfo\`;
  - Normalizar \`origin + pathname\` (sem query/fragmento) e \`method.toUpperCase()\` antes de chamar \`userManager.dpopProof(...)\`;
  - Validar assinatura \`ES256\` e claims do ID token (ex.: com \`jose\`) se a política da aplicação exigir verificação criptográfica local;
  - Implementar wrapper/interceptor HTTP DPoP, isolamento multi-aba (store customizado) e guarda de estado de logout para evitar corrida com route guards.

#### Detalhamento de \`oauth4webapi\` (v3.8.9) + \`jose\`

- **O que funciona nativamente:** \`oauth.DPoP(client, keyPair)\` gera provas \`ES256\` com \`typ: "dpop+jwt"\`, JWK limpa (\`{ kty, crv, x, y }\`), \`htu\` sem query/fragmento, \`htm\` em maiúsculas, \`ath\` e \`calculateThumbprint()\` para \`dpop_jkt\`; cacheia \`DPoP-Nonce\` por origem e expõe \`oauth.isDPoPNonceError(err)\` para retry; \`userInfoRequest\` e \`protectedResourceRequest\` enviam \`Authorization: DPoP\` + prova (\`processUserInfoResponse\` valida \`sub\`). Combinado com \`jose\` (\`createRemoteJWKSet\` + \`jwtVerify\` com \`algorithms: ['ES256']\`), cobre a verificação criptográfica do ID token via JWKS.
- **O que precisa de implementação complementar:** persistência da chave \`CryptoKeyPair\` não exportável em IndexedDB (com isolamento por aba/emissor), gestão de sessão, serialização de refresh, coordenação de logout/route guards e uso da opção \`modifyAssertion\` (ou URL pública) quando a API é chamada por proxy com origem diferente do \`htu\`.

Os trechos abaixo usam WebCrypto puro (\`examples/spa-typescript/\`) para expor cada detalhe do protocolo com medidas defensivas diretamente no código, de forma independente de framework ou biblioteca.`,

		identraStrictProfile('frontend'),

		`## 2. Informações necessárias

Inspecione primeiro o projeto existente (\`.env*\`, arquivos de configuração, código de autenticação atual) para descobrir o que já está definido. **Solicite ao desenvolvedor apenas as informações ausentes.** Nunca peça \`client_secret\` ou chaves privadas do Identra: aplicações públicas (SPA) não possuem segredos.

| Informação | Obrigatória | Finalidade | Onde encontrar | Exemplo fictício (NÃO usar em produção) | Classificação |
|---|---|---|---|---|---|
| Emissor (\`issuer\`) | Sim | Base do Discovery e validação de \`iss\` | Console → **Aplicações** → ícone **Integração OpenID Connect** → **Emissor (Issuer)** | \`https://sso.example.com/realms/acme\` | Pública |
| \`client_id\` | Sim | Identificador da aplicação pública | Console → **Aplicações** → **Identificador da aplicação (client_id)** | \`acme-web\` | Pública |
| \`redirect_uri\` | Sim | URL exata de callback após login (HTTPS obrigatório, inclusive em \`localhost\`) | Console → **Editar aplicação** → **URLs** → **Redirecionamento após login** | \`https://app.example.com/callback\` | Pública |
| \`post_logout_redirect_uri\` | Opcional (recomendada) | URL de retorno após logout SSO (deve ser rota pública) | Console → **Editar aplicação** → **URLs** → **Redirecionamento após sair (logout)** | \`https://app.example.com/\` | Pública |
| \`scope\` | Sim | Escopos solicitados (sempre conter \`openid\`; \`offline_access\` para refresh token; escopos da API se aplicável) | Console → **Editar aplicação** → **Escopos e audiência** → **Escopos permitidos** | \`openid profile email offline_access orders:read\` | Pública |
| URL base da API e topologia de proxy | Sim (se a SPA chama API) | Alvo das chamadas autenticadas e alinhamento exato do \`htu\` DPoP | Configuração da própria aplicação / proxy reverso | \`https://api.example.com\` (ou \`/api\` via proxy) | Pública |
| Política de rotas públicas/protegidas e endpoint de perfil/permissões da API | Decisão de negócio | Definir quais rotas exigem login e de onde vêm permissões locais | Código do projeto ou confirmação com o desenvolvedor | Rotas \`/\`, \`/callback\` públicas; demais protegidas | Pública |`,

		`## 3. Configuração no console do Identra

Verifique com o desenvolvedor se a aplicação já está cadastrada no console administrativo (\`https://<host-identra>/admin/\`). Use os nomes exatos dos campos abaixo:

1. **Pré-requisitos no domínio de identidade** (**Domínios de identidade**):
   - Domínio criado (**Identificador (slug)** define \`{emissor}\` e é imutável).
   - **Atributos do usuário** publicados em pelo menos uma versão (**Publicar versão v1**).
   - Em **Editar configurações** do domínio → **Declarações padrão do token (OpenID Connect)**: associar \`name\`, \`email\`, etc. aos atributos desejados.
   - *(Opcional)* Em **Autenticação**: ativar **Permitir autocadastro de novos usuários** se o link "Criar conta" dever aparecer na tela de login.
2. **Cadastrar aplicação** (**Aplicações → Nova aplicação**):
   - **Identificador da aplicação (client_id)** *(obrigatório)*: ex. \`acme-web\`.
   - **Tipo de aplicação** *(obrigatório)*: **Pública (SPA ou aplicativo móvel)**.
   - **URIs de redirecionamento (uma por linha)** *(obrigatório)*: URL HTTPS exata do callback (ex.: \`https://localhost:5173/callback\` em dev, \`https://app.example.com/callback\` em produção). **Atenção:** o console aceita cadastrar \`http://localhost\`, mas o \`/authorize\` **recusa** URIs HTTP para aplicações públicas (\`This client's redirect_uri is http and is not allowed\`).
   - **Escopos permitidos** *(obrigatório)*: incluir \`openid\`, escopos padrão necessários (\`profile\`, \`email\`, \`offline_access\`) e eventuais escopos próprios da API (ex. \`orders:read\`).
   - **Exigir tela de consentimento do usuário antes de emitir tokens** *(opcional)*: marque se desejar tela de consentimento no primeiro login.
3. **Completar em Editar aplicação**:
   - Seção **URLs**:
     - **Redirecionamento após login**: deve bater caractere por caractere com \`redirect_uri\`.
     - **Redirecionamento após sair (logout)**: deve bater exatamente com \`post_logout_redirect_uri\`.
     - **Origens permitidas (CORS)** *(obrigatório para SPA)*: origem HTTPS exata da SPA (ex.: \`https://app.example.com\`, sem barra final, caminho ou wildcard; HTTP só é aceito para loopback nesta lista). Libera \`/token\`, \`/userinfo\` e \`/revoke\` (propaga em até 30 s).
   - Seção **Escopos e audiência**:
     - **Escopos permitidos**: qualquer escopo fora desta lista (inclusive \`profile\`/\`email\`) é descartado silenciosamente pelo \`/authorize\`.
     - **Escopos padrão** *(opcional)*: apenas sugestão de escopos (subconjunto dos permitidos).
     - **Audiências adicionais** *(obrigatório se chama API protegida)*: identificador exato da API (ex.: \`acme-api\`) — deve corresponder exatamente ao \`API_AUDIENCE\` validado pelo backend.
   - Seção **Tokens**:
     - **Token de acesso (segundos)** (60 a 900 s), **ID token (segundos)** (60 a 900 s), **Token de atualização (segundos)** (300 a 2.592.000 s).
     - **Emitir token de atualização (refresh token; requer o escopo offline_access)**: marque se a SPA usa refresh token.
     - **Formato do token de acesso**: **JWT** (validação local na API) ou **Opaco** (introspecção na API).
   - Seção **Declarações do token** *(opcional)*:
     - **Incluir declarações padrão no ID token**: desmarcado por padrão (declarações padrão vêm sempre em \`/userinfo\`).

### Erros típicos causados por configuração incorreta no console

| Sintoma | Causa provável no console |
|---|---|
| \`This client's redirect_uri is http and is not allowed\` | URI cadastrada com \`http://\` em aplicação pública; troque para \`https://\`. |
| \`The requested redirect_uri is missing in the client configuration\` | Divergência de porta, barra final, caminho ou esquema em **Redirecionamento após login**. |
| Erro de CORS no navegador em \`/token\`, \`/userinfo\` ou \`/revoke\` | Origem ausente ou com barra final em **Origens permitidas (CORS)** (ou aguardando cache de até 30 s). |
| API responde \`401 invalid_token\` (audiência) | Identificador da API ausente em **Audiências adicionais**. |
| \`refresh_token\` não vem na resposta | Falta \`offline_access\` em **Escopos permitidos**/\`scope\` ou **Emitir token de atualização** desmarcado. |
| Escopo da API ausente no token | Escopo não incluído em **Escopos permitidos** (descartado silenciosamente). |`,

		migrationSection('frontend'),

		`## 4. Implementação passo a passo

Siga a sequência lógica abaixo, adaptando nomes de módulos, armazenamento de estado e roteamento ao framework da aplicação existente.

### Etapa 1 — Análise da aplicação existente
- **Objetivo:** mapear framework, roteador, route guards, cliente HTTP (fetch/axios/etc.), gerenciador de estado, topologia de proxy (dev e produção), variáveis de ambiente e testes existentes.
- **Resultado esperado:** plano claro dos arquivos a criar/alterar sem quebrar rotas ou contratos existentes.

### Etapa 2 — Identificação dos requisitos
- **Objetivo:** confirmar se a SPA usa \`offline_access\` (refresh token), quais rotas são públicas/protegidas, se chama uma ou mais APIs (diretamente ou atrás de proxy) e se precisa de reautenticação recente (\`max_age\`/\`prompt=login\`).
- **Como validar:** todas as linhas obrigatórias da seção **2. Informações necessárias** preenchidas ou solicitadas ao desenvolvedor.

### Etapa 3 — Configuração da aplicação pública no Identra
- **Objetivo:** garantir que o client público no console possua \`redirect_uri\` HTTPS, \`post_logout_redirect_uri\`, **Origens permitidas (CORS)**, **Escopos permitidos** e **Audiências adicionais** alinhados com o backend.

### Etapa 4 — Variáveis de ambiente e configuração pública
- **Objetivo:** centralizar e validar a configuração pública na inicialização (esquema HTTP/HTTPS, remoção de barra final e presença de \`openid\` em \`scope\`).
- **Atenção:** tudo que entra no bundle do navegador é público; nunca coloque segredos em variáveis de ambiente do frontend. Em desenvolvimento local, sirva a SPA em **HTTPS** (ex.: \`@vitejs/plugin-basic-ssl\` ou \`mkcert\`).

${fromExample('spa-typescript/.env.example', undefined, 'Referência de variáveis (valores fictícios de dev em `examples/spa-typescript/.env.example`):')}

> **Nota sobre o exemplo:** o \`.env.example\` acima usa \`http://localhost:28080\` e \`http://localhost:8090\` apenas para o ambiente local de desenvolvimento dos exemplos, e \`orders:read\` é um escopo de negócio fictício da API de exemplo. Em produção, use **HTTPS** em todas as URLs.

${fromExample('spa-typescript/src/config.ts', 'config')}

### Etapa 5 — Estrutura dos módulos de autenticação
- **Objetivo:** isolar protocolo OIDC/DPoP da camada de UI/framework:
  - \`config\`: leitura e validação das variáveis públicas;
  - \`oidc/encoding\`: utilitários base64url, CSPRNG, SHA-256 e decodificação de header/payload JWT;
  - \`oidc/pkce\`: geração de \`code_verifier\` e \`code_challenge\` (S256);
  - \`oidc/dpop\`: gerenciamento da chave P-256 não exportável em IndexedDB (com isolamento por aba e fallback em memória), thumbprint RFC 7638, construção canônica de \`htu\` e criação de provas DPoP;
  - \`oidc/client\`: discovery validado, login, callback de uso único, troca de code com \`use_dpop_nonce\` e \`Retry-After\`, validação completa de ID token com cache de JWKS, sessão, \`/userinfo\`, refresh protegido contra corrida de logout e logout seguro;
  - \`api\`: wrapper/interceptor HTTP que anexa \`Authorization: DPoP\` + \`DPoP\` com \`htu\` correto e trata \`401\`/\`403\`/\`429\`/\`503\` de forma diferenciada.

### Etapa 6 — Tipos, constantes, utilitários defensivos e tratamento de erros
- **Objetivo:** tipar discovery, resposta de tokens, claims do ID token, sessão, opções de login, desafio \`WWW-Authenticate\`, erros OAuth (com \`retryAfter\`) e erros da API, além de encapsular acesso seguro a \`sessionStorage\`, validação de \`returnTo\`, timeouts de rede e leitura defensiva de JSON.

${fromSlice('spa-typescript/src/oidc/client.ts', /^interface Discovery \{/, /^let jwksCache:/, 'Referência de tipos, `OAuthError` e caches (`examples/spa-typescript/src/oidc/client.ts`):')}

${fromSlice('spa-typescript/src/oidc/client.ts', /^\/\/ Transient values/, /^\/\/ #region discovery/, 'Referência de chaves de armazenamento e utilitários defensivos (`examples/spa-typescript/src/oidc/client.ts`):')}

${fromSlice('spa-typescript/src/api.ts', /^\/\*\* Error answered by your API/, /^\/\/ #region api-fetch/, 'Referência de `ApiError` (`examples/spa-typescript/src/api.ts`):')}

> **Recomendação para ambientes multi-emissor na mesma origem:** se a mesma origem puder alternar entre domínios ou múltiplos \`client_id\`, inclua \`issuer\` e \`clientId\` no prefixo das chaves de \`sessionStorage\` (ex.: \`identra:\${issuer}:\${clientId}:session\`) e na chave do IndexedDB. Nunca registre tokens, provas DPoP, \`code\`, \`code_verifier\` ou \`refresh_token\` em logs ou telemetria.

### Etapa 7 — Funções auxiliares (encoding, aleatoriedade e hash)
- **Objetivo:** fornecer codificação base64url sem padding (RFC 4648 §5), geração criptográfica (\`crypto.getRandomValues\`), SHA-256 (\`crypto.subtle.digest\`) e decodificação de cabeçalho/payload JWT (somente após verificação da assinatura).

${fromExample('spa-typescript/src/oidc/encoding.ts')}

### Etapa 8 — Discovery OpenID Connect
- **Objetivo:** obter os endpoints dinamicamente em \`{emissor}/.well-known/openid-configuration\`, validar campos obrigatórios e fazer cache em memória com timeout de rede.
- **Requisito obrigatório de segurança:** rejeitar o documento se \`doc.issuer !== config.issuer\` (comparação exata de string) ou se qualquer endpoint obrigatório estiver ausente/malformado. Nunca montar URLs de protocolo manualmente quando o discovery está disponível.

${fromExample('spa-typescript/src/oidc/client.ts', 'discovery')}

### Etapa 9 — PKCE com S256
- **Objetivo:** gerar \`code_verifier\` (43–128 chars via CSPRNG) e \`code_challenge = BASE64URL(SHA256(code_verifier))\`. O Identra exige \`code_challenge_method=S256\` e rejeita \`plain\`.

${fromExample('spa-typescript/src/oidc/pkce.ts', 'pkce')}

### Etapa 10 — Geração de \`state\` e \`nonce\`
- **Objetivo:** gerar \`state\` (proteção contra CSRF no callback) e \`nonce\` (vínculo do ID token à tentativa de login) com \`randomString(16)\` (128 bits de entropia) a cada tentativa de login e persistir junto com \`verifier\`, \`returnTo\` (sanitizado) e \`maxAge\` opcional em \`sessionStorage\` até o callback.

### Etapa 11 — Geração e armazenamento da chave DPoP
- **Objetivo:** gerar um par ECDSA P-256 com \`extractable: false\` (a chave privada nunca pode ser exportada por scripts) e armazená-lo em IndexedDB via structured clone, com identificador por aba em \`sessionStorage\` e fallback controlado em memória se o IndexedDB estiver indisponível.
- **Requisito específico do Identra:** tokens de atualização de aplicações públicas ficam presos permanentemente à chave DPoP do login. Usar \`getDPoPKey(false)\` ao assinar com uma sessão existente detecta a perda da chave (ex.: dados do site limpos), permitindo limpar a sessão órfã e conduzir a um novo login em vez de entrar em loop de \`invalid_dpop_proof\`.

${fromExample('spa-typescript/src/oidc/dpop.ts', 'key')}

### Etapa 12 — Cálculo do \`dpop_jkt\`
- **Objetivo:** validar que a chave pública é EC P-256, exportar contendo **apenas** \`kty\`, \`crv\`, \`x\`, \`y\` e calcular o thumbprint RFC 7638 (JSON canônico com chaves em ordem lexicográfica \`crv\`, \`kty\`, \`x\`, \`y\`, sem espaços, SHA-256 em base64url).

${fromExample('spa-typescript/src/oidc/dpop.ts', 'thumbprint')}

### Etapa 13 — Geração de provas DPoP
- **Objetivo:** assinar um JWT \`dpop+jwt\` (ES256) **novo a cada requisição HTTP** (\`jti\` de uso único, validade 60 s, tolerância ±5 s), construindo \`htu\` canônico sem query string nem fragmento (RFC 9449 §4.2).
- **Regras exatas aceitas pelo Identra:**
  - Cabeçalho JWS: \`alg: "ES256"\`, \`typ: "dpop+jwt"\` e \`jwk\` com \`kty\`, \`crv\`, \`x\`, \`y\` (nunca inclua \`ext\`, \`d\`, \`jku\`, \`x5u\`, \`x5c\`, \`crit\` nem \`kid\` no cabeçalho JWS externo — o WebCrypto adiciona \`ext\`/\`key_ops\` ao exportar, por isso filtre explicitamente para \`{ kty, crv, x, y }\`).
  - Payload: \`jti\` (1–256 chars, único), \`htm\` (método HTTP em maiúsculas), \`htu\` (\`scheme://host[:port]/path\` em minúsculas, sem porta padrão \`:443\`/\`:80\`, **sem query string nem fragmento**), \`iat\` (epoch em segundos), \`nonce\` (obrigatório no \`/token\`), \`ath\` (\`base64url(SHA-256(access_token))\`, obrigatório no \`/userinfo\` e na API).

${fromExample('spa-typescript/src/oidc/dpop.ts', 'proof')}

### Etapa 14 — Inicialização do login (\`/authorize\`)
- **Objetivo:** montar a URL de autorização com \`response_type=code\`, \`client_id\`, \`redirect_uri\`, \`scope\`, \`state\`, \`nonce\`, \`code_challenge\`, \`code_challenge_method=S256\` e \`dpop_jkt\`, sanitizar \`returnTo\`, bloquear execução durante \`logging_out\` e navegar a janela inteira (\`location.assign\`).
- **Parâmetros opcionais suportados pelo Identra:**
  - \`prompt\`: \`login\` (exige nova senha/MFA mesmo com sessão SSO ativa), \`consent\` (força tela de consentimento) ou \`none\` (retorna \`login_required\`/\`consent_required\` sem UI). \`create\` e \`select_account\` **não** são suportados.
  - \`max_age\`: idade máxima em segundos da autenticação do usuário (validada em \`auth_time\` do ID token durante o callback).
  - \`ui_locales\`: \`pt-BR\` ou \`en\`.
  - \`acr_values\`, \`request\` e \`request_uri\` **não** são suportados.
- **Telas gerenciadas pelo Identra:** login, autocadastro ("Criar conta"), confirmação de e-mail, MFA (TOTP), consentimento, "Esqueci minha senha" e a página de autogerenciamento da conta (\`{emissor}/account\`, acessível por link direto de navegação) são renderizados pelo Identra. O \`/authorize\` grava o cookie \`identra_login_binding\` (\`HttpOnly\`, \`SameSite=Lax\`, 10 min) no navegador que iniciou o fluxo e envia \`Cross-Origin-Opener-Policy: same-origin\`; não use popups dependentes de \`window.opener\`.

${fromExample('spa-typescript/src/oidc/client.ts', 'login')}

### Etapa 15 — Processamento do callback
- **Objetivo:** garantir execução única por navegação (protegendo contra React StrictMode / montagens duplicadas), limpar imediatamente \`code\`/\`state\`/\`error\` da URL com \`history.replaceState\`, descartar \`PENDING\` em uso único mesmo em erro, validar \`state\`, trocar o \`code\` por tokens, validar o ID token, salvar a sessão e devolver \`returnTo\` sanitizado contra *open redirect*.

${fromExample('spa-typescript/src/oidc/client.ts', 'callback')}

### Etapa 16 e Etapa 17 — Troca do authorization code e tratamento de \`use_dpop_nonce\`
- **Objetivo:** enviar \`POST {token_endpoint}\` (\`application/x-www-form-urlencoded\`, sem query string e sem parâmetros repetidos) com prova DPoP assinada pela mesma chave do \`dpop_jkt\`, timeout de rede e parse defensivo de JSON (evitando \`SyntaxError\` em respostas \`429\`/\`503\`/\`5xx\` vazias ou HTML e preservando \`Retry-After\`).
- **Fluxo obrigatório de nonce no Identra:** a primeira tentativa sem o nonce atual recebe \`400 Bad Request\` com cabeçalho \`DPoP-Nonce: <valor>\` e corpo \`{"error":"use_dpop_nonce","error_description":"fresh DPoP nonce is required"}\`. Salve o \`DPoP-Nonce\` (TTL de 60 s por chave/domínio) e repita **exatamente uma vez** com uma **nova prova** (\`jti\` novo + \`nonce\`). Confira que \`token_type === "DPoP"\` e que \`access_token\` e \`expires_in\` são válidos.

${fromExample('spa-typescript/src/oidc/client.ts', 'token-request')}

### Etapa 18 — Validação do ID token
- **Objetivo:** verificar assinatura criptográfica (\`ES256\` via JWKS em cache com TTL e cooldown por \`kid\` desconhecido), cabeçalho (\`alg: "ES256"\`, \`typ: "JWT"\` ou ausente — recusando \`at+jwt\`/\`logout+jwt\`, \`kid\` presente e chave \`use: "sig"\`) e todas as claims obrigatórias (\`iss\`, \`sub\`, \`aud\`, \`azp\`, \`exp\`, \`iat\`, \`nbf\`, \`nonce\` no login, \`sub\` consistente no refresh e \`auth_time\` quando \`max_age\` foi solicitado). O ID token **nunca** deve ser enviado para APIs no lugar do access token.
- **Declarações no refresh e dados de perfil:** ao receber um novo ID token em \`grant_type=refresh_token\`, o Identra omite \`nonce\`, \`acr\` e \`c_hash\` (mantendo \`iss\`, \`sub\`, \`aud\`, \`exp\`, \`iat\`, \`auth_time\`, \`azp\`, \`client_id\`, \`at_hash\`, \`sid\`, \`amr\`). Declarações padrão (\`name\`, \`email\`) ficam somente em \`/userinfo\` por padrão, a menos que **Incluir declarações padrão no ID token** esteja marcado na aplicação.

${fromExample('spa-typescript/src/oidc/client.ts', 'verify-id-token')}

### Etapa 19 — Gerenciamento da sessão e segurança de armazenamento
- **Trade-offs arquiteturais (decisão da aplicação consumidora):**

| Estratégia | Prós | Contras |
|---|---|---|
| **Memória (estado da SPA)** | Menor superfície de persistência | Recarregar a página perde o access token (exige novo fluxo ou BFF) |
| **\`sessionStorage\` (usado no exemplo)** | Sobrevive ao reload e é isolado por aba | Acessível via JavaScript em caso de XSS |
| **Backend-for-Frontend (BFF)** | Tokens ficam fora do navegador (cookie \`HttpOnly\`) | Exige camada de servidor para a SPA |

- **Limitação do DPoP diante de XSS:** o vínculo DPoP com chave não exportável impede que um atacante **exfiltre** o token e o utilize fora do navegador da vítima, mas **não impede** que um script XSS rodando dentro da própria página assine novas provas usando a API \`crypto.subtle\`. Por isso, aplique **Content-Security-Policy (CSP)** estrita, sanitize HTML e minimize scripts de terceiros.

### Etapa 20 — Consulta ao \`/userinfo\`
- **Objetivo:** obter declarações padrão (\`name\`, \`email\`, \`email_verified\`, \`phone_number\`, \`picture\`, etc.) e personalizadas mapeadas para \`userinfo\`.
- **Foto de perfil (\`picture\`):** quando o domínio habilita o atributo \`avatar\` com \`public_url: true\` e o escopo \`profile\` é concedido, \`/userinfo\` retorna \`picture\` com a URL opaca revogável \`{emissor}/static/avatars/{token}\` (\`Cross-Origin-Resource-Policy: cross-origin\`, pronta para \`<img src>\`). A URL muda a cada troca de foto e retorna \`404\` imediatamente ao remover a foto ou desativar \`public_url\`.
- **Requisitos do Identra e validações obrigatórias:** aceita \`GET\` ou \`POST\` com \`Authorization: DPoP <access_token>\` e prova DPoP nova com \`ath\` (não exige nonce; recusa \`?access_token=\` na query). Sempre inspecione \`WWW-Authenticate\` em \`401\` (nunca renove em \`invalid_dpop_proof\`), valide \`profile.sub === session.claims.sub\` (OIDC Core §5.3.4) e confira \`email_verified === true\` antes de confiar no e-mail em domínios cujo login não é o e-mail.

${fromExample('spa-typescript/src/oidc/client.ts', 'userinfo')}

### Etapa 21 — Renovação e rotação dos tokens
- **Objetivo:** renovar o access token antes de expirar ou diante de \`401 invalid_token\`, usando a **mesma chave DPoP**, serializando chamadas concorrentes e descartando respostas tardias caso um logout tenha sido iniciado durante a requisição (\`sessionEpoch\`).
- **Regras obrigatórias do Identra:**
  - Refresh tokens são rotacionados a cada uso: salve imediatamente o novo \`refresh_token\`. Reutilizar um refresh token já rotacionado responde \`400 invalid_grant\` e **revoga toda a família** de tokens daquela aplicação.
  - Resposta \`invalid_grant\` significa sessão encerrada/expirada/revogada (também ocorre nas outras sessões ao trocar senha ou e-mail de login): limpe a sessão local e solicite novo login.
  - Sem \`refresh_token\`, continue retornando o \`access_token\` enquanto \`expiresAt > Date.now()\` e só descarte a sessão quando expirar de fato.
  - Em falhas temporárias de rede, \`429\` ou \`503\`, **não** descarte a sessão local imediatamente; propague erro transitório.

${fromExample('spa-typescript/src/oidc/client.ts', 'session')}

### Etapa 22 e Etapa 23 — Inicialização da aplicação, ciclo de vida e proteção de rotas
- **Objetivo:** integrar o estado de autenticação ao bootstrap e ao roteador da SPA (React, Vue, Angular, Svelte ou Vanilla JS) sem loops de redirecionamento.

${fromExample('spa-typescript/src/main.ts', undefined, 'Referência de roteamento e inicialização Vanilla JS (`examples/spa-typescript/src/main.ts`):')}

Implemente os seguintes estados no ciclo de vida do framework existente:
1. **Inicialização em \`/callback\`:** renderize estado de carregamento, execute \`handleCallback()\` **uma única vez**, limpe \`code\`/\`state\` da URL com \`history.replaceState\`, valide e navegue para \`returnTo\` seguro. Em erro no callback (ex.: \`access_denied\` ou \`invalid_state\`), **não redirecione automaticamente para \`login()\`** (previne loop infinito); limpe a URL e exiba tela de erro com botão explícito "Tentar novamente".
2. **Inicialização com sessão existente (inclusive reload):** carregue a sessão e verifique se a chave DPoP existe; se o access token estiver válido (ou renovável via \`refresh_token\`), hidrate o estado autenticado antes de liberar rotas protegidas. Se a renovação falhar por \`invalid_grant\`, limpe a sessão e trate como não autenticado; se falhar por erro de rede/\`503\`, exiba estado recuperável com "Tentar novamente".
3. **Inicialização sem sessão e acesso direto a rotas protegidas:** se a rota for pública, renderize normalmente; se for protegida e o estado **não** for \`logging_out\`, preserve a rota completa (\`pathname + search + hash\`, validada como relativa) como \`returnTo\` e inicie \`login(returnTo)\` (ou redirecione para uma tela pública de entrada do app).
4. **Prevenção de loops de redirecionamento:** nunca dispare \`login()\` automaticamente após erro retornado no callback, durante \`logging_out\`, após \`403\` da API ou após falha de \`invalid_dpop_proof\`.
5. **Retorno após logout:** configure a rota de \`post_logout_redirect_uri\` como **pública** (ex.: \`/\` ou \`/signed-out\`), para evitar que o guard dispare login imediato assim que o usuário volta do Identra.
6. **Perda/indisponibilidade da chave DPoP:** \`getAccessToken()\` detecta a ausência da chave (\`getDPoPKey(false)\`), limpa a sessão órfã e conduz para novo login sem loop de \`invalid_dpop_proof\`.

### Etapa 24 — Integração com o cliente HTTP (chamando sua API) e construção do \`htu\` atrás de proxy reverso
- **Objetivo:** enviar \`Authorization: DPoP <access_token>\` e \`DPoP: <prova nova com ath>\` em toda requisição à API da aplicação, construir corretamente o \`htu\` em qualquer topologia de proxy e tratar respostas \`401\`/\`403\`/\`429\`/\`503\` de forma diferenciada.
- **CORS na sua API:** se a API estiver em outra origem, ela precisa aceitar \`Authorization\` e \`DPoP\` em \`Access-Control-Allow-Headers\` e expor \`WWW-Authenticate\` em \`Access-Control-Expose-Headers\` para o JavaScript conseguir ler o desafio.

${fromExample('spa-typescript/src/api.ts', 'api-fetch')}

#### Construção do \`htu\` atrás de proxy reverso, API Gateway e proxy de desenvolvimento (RFC 9449 §4.2 e §4.3)

Em ambientes com Caddy, Nginx, Docker, Ingress, API Gateway ou proxy de desenvolvimento (Vite, Webpack, Next.js), erros \`401 invalid_dpop_proof\` quase sempre decorrem de divergência entre o \`htu\` assinado pelo navegador e o \`expectedHTU\` reconstruído pela API.

**Diferencie os quatro conceitos de URL:**

| Conceito | Exemplo | Papel no DPoP |
|---|---|---|
| **1. URL pública do navegador** | \`https://app.example.com/api/orders?page=2#top\` | URL efetivamente requisitada pelo navegador (resolvendo URLs relativas contra \`window.location.origin\`). Base normativa do \`htu\` (RFC 9449 §4.2). |
| **2. URL interna dos containers** | \`http://api:8080/orders\` | Endereço de rede interna após terminação TLS e roteamento do proxy. **Nunca** deve ser usada como \`htu\` nem exposta ao cliente. |
| **3. URL encaminhada pelo proxy** | \`http://api:8080/orders\` + \`X-Forwarded-Proto: https\`, \`X-Forwarded-Host: app.example.com\`, opcional \`X-Forwarded-Prefix: /api\` | Metadados de transporte entre proxy e backend. Só podem ser considerados quando o peer é um proxy explicitamente confiável **e** validados contra configuração estática. |
| **4. URL de validação da API (\`expectedHTU\`)** | \`https://app.example.com/api/orders\` | URL pública canônica reconstruída pela API a partir de \`API_PUBLIC_ORIGIN\` (+ \`API_PUBLIC_BASE_PATH\` se o proxy remover prefixo) + \`escapedPath\`, comparada com \`claims.htu\`. |

**Cenários práticos de correspondência entre frontend e backend:**

| Cenário | Navegador chama | Proxy encaminha para o backend | \`htu\` assinado pelo frontend | Configuração na API (\`expectedHTU\`) |
|---|---|---|---|---|
| **Cenário A — Comunicação direta** (origens distintas, com CORS na API) | \`https://api.example.com/orders?page=2\` | *(sem proxy)* \`https://api.example.com/orders?page=2\` | \`https://api.example.com/orders\` | \`API_PUBLIC_ORIGIN=https://api.example.com\` → \`https://api.example.com/orders\` |
| **Cenário B — Proxy reverso com terminação TLS** (Caddy/Nginx/Docker, sem reescrita de caminho) | \`https://api.example.com/orders\` | \`http://api:8080/orders\` | \`https://api.example.com/orders\` | \`API_PUBLIC_ORIGIN=https://api.example.com\` → \`https://api.example.com/orders\` |
| **Cenário C — Proxy / API Gateway com reescrita de caminho** (remove prefixo \`/api\`) | \`https://app.example.com/api/orders\` | \`http://api:8080/orders\` | \`https://app.example.com/api/orders\` | \`API_PUBLIC_ORIGIN=https://app.example.com\` + \`API_PUBLIC_BASE_PATH=/api\` → \`https://app.example.com/api/orders\` *(se o proxy **preservar** \`/api\` ao encaminhar, deixe \`API_PUBLIC_BASE_PATH\` vazio)* |
| **Cenário D — Proxy de desenvolvimento** (Vite/Webpack em \`https://localhost:5173\` encaminhando \`/api/*\` para \`http://localhost:38081\`) | \`fetch('/api/orders?page=1')\` (URL relativa) | \`http://localhost:38081/api/orders?page=1\` | **Opção 1 (padrão RFC 9449):** \`https://localhost:5173/api/orders\`<br>**Opção 2 (API compartilhada com Insomnia/cURL em \`38081\`):** \`http://localhost:38081/api/orders\` (via \`VITE_API_PUBLIC_ORIGIN\`) | **Opção 1:** \`API_PUBLIC_ORIGIN=https://localhost:5173\`<br>**Opção 2:** \`API_PUBLIC_ORIGIN=http://localhost:38081\` (ambos os lados usam exatamente a mesma origem!) |

**Regras obrigatórias de normalização e segurança (RFC 9449 §4.2 / §4.3 e comportamento do Identra):**
1. **Determinar a URL efetiva no navegador:** resolva sempre a URL da requisição com \`new URL(input, window.location.origin)\` — isso trata tanto URLs absolutas (\`https://api.example.com/orders\`) quanto relativas (\`/api/orders\`).
2. **Normalizar o \`htu\`:** esquema (\`https:\`/\`http:\`) e host em minúsculas; omitir portas padrão (\`:443\` em \`https\`, \`:80\` em \`http\`) e preservar portas não padrão (\`:8443\`, \`:38081\`); manter o \`pathname\` exato (incluindo \`/\` quando raiz e percent-encoding); **sempre remover query string (\`?...\`) e fragmento (\`#...\`)** — \`\${resolved.origin}\${resolved.pathname}\` (implementado em \`buildDPoPHtu()\`).
3. **Nunca enviar credenciais na URL (\`user:pass@\`):** recuse URLs com userinfo no \`htu\`.
4. **Proxy de desenvolvimento (Cenário D):** prefira alinhar \`API_PUBLIC_ORIGIN\` da API em dev com a origem do dev server (\`https://localhost:5173\`), evitando desvios no frontend. Use \`VITE_API_PUBLIC_ORIGIN\` apenas quando o backend em desenvolvimento precisar manter sua própria origem direta (ex.: \`http://localhost:38081\`) para outros clientes locais — e garanta que em produção \`VITE_API_PUBLIC_ORIGIN\` fique vazio ou idêntico à origem pública real servida ao navegador.
5. **Não confiar indiscriminadamente em cabeçalhos encaminhados no backend:** a API **nunca** deve montar \`expectedHTU\` confiando cegamente em \`Host\`, \`X-Forwarded-Host\`, \`X-Forwarded-Proto\` ou \`X-Forwarded-Prefix\` recebidos da rede (um atacante poderia forjar cabeçalhos para anular a vinculação \`htu\`). Configure \`API_PUBLIC_ORIGIN\` (e \`API_PUBLIC_BASE_PATH\`, quando houver reescrita) estaticamente, ou valide \`X-Forwarded-*\` somente quando vindos de proxies confiáveis contra a origem pública configurada (padrão adotado pelo próprio Identra via \`PUBLIC_BASE_URL\` + \`TRUSTED_PROXIES\` e por \`examples/go-resource-server\` via \`API_PUBLIC_ORIGIN\`).

### Etapa 25 — Carregamento do perfil e das permissões da API
- **Objetivo:** separar identidade (OIDC) de autorização de negócio (API).
  - Use \`/userinfo\` (ou claims do ID token) para dados de identidade básicos (\`sub\`, \`name\`, \`email\`, \`email_verified\`).
  - Se a aplicação possui roles, permissões locais, perfil corporativo ou status de conta (ativo/pendente/bloqueado) mantidos no backend, carregue-os do endpoint próprio da API (ex.: \`GET /api/me\`) após autenticar e use-os para controlar visibilidade de UI (lembrando que a autorização real acontece sempre no backend).

### Etapa 26 — Logout e prevenção de corrida com route guards
- **Objetivo:** encerrar a sessão completamente sem disparar novo login em corrida com route guards, observadores de estado, interceptadores HTTP ou renovações em andamento:
  1. **Sinalizar início explícito do logout** (estado \`logging_out\`, idempotente em cliques duplicados) e **incrementar \`sessionEpoch\`** imediatamente — bloqueando novas chamadas a \`login()\`, suspendendo renovações automáticas e invalidando respostas tardias de \`refresh()\` já em voo.
  2. **Cancelar requisições pendentes** da aplicação (via \`AbortController\`) e fazer interceptadores ignorarem \`401\` durante \`logging_out\`.
  3. **Limpar estado local** (\`SESSION\`, \`NONCE\`, chave DPoP desta aba e notificação multi-aba) sem disparar \`login()\` nos listeners.
  4. **Revogar o \`refresh_token\`** via \`POST {revocation_endpoint}\` com \`token\`, \`token_type_hint=refresh_token\` e \`client_id\` (sem prova DPoP; *best effort* com timeout curto — falha de rede não deve impedir o encerramento SSO).
  5. **Redirecionar o navegador** para \`{end_session_endpoint}\` com \`id_token_hint\`, \`client_id\` e \`post_logout_redirect_uri\` apontando para uma **rota pública** (sem \`id_token_hint\`, o Identra exibe página de confirmação; sem \`post_logout_redirect_uri\`, o Identra redireciona para \`/realms/{slug}/login\`).
  6. **Recuperação em caso de falha antes do redirect** (ex.: \`discover()\` offline): como a sessão local já foi limpa, sair do estado \`logging_out\` para \`unauthenticated\` e exibir aviso/botão recuperável — nunca deixar a tela travada permanentemente em "Saindo...".
- **Efeito sobre tokens já emitidos:** \`/revoke\` + \`/logout\` encerram a sessão SSO e revogam imediatamente refresh tokens, tokens opacos e \`/userinfo\`; entretanto, access tokens **JWT** validados localmente (stateless) por APIs continuam aceitos até \`exp\` (validade curta, padrão 300 s).

${fromExample('spa-typescript/src/oidc/client.ts', 'logout')}

#### Condição de corrida entre logout, route guards, interceptadores e renovações tardias

**Por que a corrida acontece em SPAs:** quando o usuário clica em **Sair** estando em uma rota protegida (ex.: \`/dashboard\`), limpar o estado reativo da sessão (\`session = null\`) **antes** de concluir o redirecionamento para \`end_session_endpoint\` faz com que route guards (\`<RequireAuth>\`, \`beforeEach\`, \`CanActivate\`) e observadores de estado interpretem a ausência de sessão como "usuário não autenticado" e disparem \`login()\` automaticamente — cancelando o redirecionamento ao \`/logout\` e reentrando imediatamente pela sessão SSO ainda ativa no Identra (loop de login/logout). O mesmo ocorre se uma requisição à API em voo receber \`401\` durante o logout e o interceptor tentar \`refresh()\` ou \`login()\`, ou se uma renovação (\`refresh()\`) iniciada antes do logout responder depois da limpeza local e recriar a sessão em \`sessionStorage\`.

**Nunca tente contornar essa corrida com \`setTimeout\` arbitrário.** Use uma máquina de estados explícita com estado intermediário \`logging_out\`, \`sessionEpoch\` monotônico e \`AbortController\` para requisições em andamento:

\`\`\`ts
// Coordenador de estado de autenticação adaptável a React, Vue, Angular, Svelte ou Vanilla JS.
export type AuthStatus = 'initializing' | 'authenticated' | 'unauthenticated' | 'logging_out';

export interface AuthSnapshot {
	status: AuthStatus;
	session: Session | null;
	error: string | null;
}

export class AuthCoordinator {
	private snapshot: AuthSnapshot = { status: 'initializing', session: null, error: null };
	private epoch = 0;
	private inflightApi = new AbortController();
	private renewTimer: ReturnType<typeof setTimeout> | undefined;
	private listeners = new Set<(s: AuthSnapshot) => void>();

	get state(): AuthSnapshot {
		return this.snapshot;
	}

	/** Sinal repassado às chamadas da API para abortá-las no início do logout. */
	get requestSignal(): AbortSignal {
		return this.inflightApi.signal;
	}

	subscribe(fn: (s: AuthSnapshot) => void): () => void {
		this.listeners.add(fn);
		return () => this.listeners.delete(fn);
	}

	private setState(next: AuthSnapshot): void {
		this.snapshot = next;
		this.listeners.forEach((fn) => fn(next));
	}

	/** Decisão determinística para route guards (<RequireAuth>, router.beforeEach, CanActivate). */
	guardDecision(): 'render_loading' | 'allow' | 'redirect_to_login' {
		if (this.snapshot.status === 'initializing' || this.snapshot.status === 'logging_out') {
			return 'render_loading'; // NUNCA dispara login() enquanto logging_out!
		}
		return this.snapshot.status === 'authenticated' ? 'allow' : 'redirect_to_login';
	}

	/** Usado por interceptadores HTTP ao receber 401: impede refresh/login durante logout. */
	canHandleUnauthorized(): boolean {
		return this.snapshot.status === 'authenticated';
	}

	/** Aplica resultado de refresh somente se o epoch não mudou e não há logout em curso. */
	commitRefreshedSession(startEpoch: number, renewed: Session | null): void {
		if (this.snapshot.status === 'logging_out' || startEpoch !== this.epoch) {
			return; // Resposta tardia de refresh anterior ao logout: descartar!
		}
		this.setState({
			status: renewed ? 'authenticated' : 'unauthenticated',
			session: renewed,
			error: null,
		});
	}

	/** Inicia logout coordenado (idempotente; sem temporizadores arbitrários). */
	async beginLogout(performOidcLogout: () => Promise<never>): Promise<void> {
		if (this.snapshot.status === 'logging_out') return;
		this.epoch += 1;
		if (this.renewTimer) {
			clearTimeout(this.renewTimer);
			this.renewTimer = undefined;
		}
		// Aborta chamadas pendentes à API e cria novo controller para futuras sessões.
		this.inflightApi.abort();
		this.inflightApi = new AbortController();

		// Mantém UI em estado de transição ("Encerrando sessão...") sem acionar route guards.
		this.setState({ status: 'logging_out', session: null, error: null });

		try {
			await performOidcLogout(); // revoga refresh_token, limpa storage/DPoP e navega para /logout
		} catch (err) {
			// Recuperação: sessão local já foi limpa; libera UI sem loop automático de login.
			this.setState({
				status: 'unauthenticated',
				session: null,
				error: err instanceof Error ? err.message : 'Não foi possível encerrar a sessão SSO',
			});
		}
	}
}
\`\`\`

**Regras de comportamento durante \`logging_out\`:**
- **Route guards:** enquanto \`status === 'logging_out'\`, renderizam indicador de carregamento ("Encerrando sessão...") e **jamais** chamam \`login()\`.
- **Interceptadores HTTP:** abortam requisições pendentes com \`AbortController\` e, se alguma resposta \`401\` chegar durante \`logging_out\`, **não** disparam \`refresh()\` nem \`login()\` (apenas rejeitam/ignoram silenciosamente).
- **Renovações automáticas e tardias:** cancelar timers proativos imediatamente ao entrar em \`logging_out\`; \`refresh()\` captura \`startEpoch\` no início e descarta a gravação caso \`status === 'logging_out'\` ou \`sessionEpoch !== startEpoch\`.
- **Rota de retorno (\`post_logout_redirect_uri\`):** deve apontar sempre para uma **rota pública** (ex.: \`/\` ou \`/signed-out\`), fora de qualquer route guard autenticado.

**Critérios de teste para detectar e prevenir loops de login/logout:**
1. Disparar \`logout()\` a partir de uma rota protegida e verificar que \`login()\` **não** é invocado enquanto a navegação para \`end_session_endpoint\` está pendente.
2. Iniciar \`refresh()\` lento, chamar \`logout()\` antes de o \`/token\` responder, resolver a resposta do \`/token\` depois da limpeza local e confirmar que a sessão **não** é recriada em \`sessionStorage\` nem no estado da SPA.
3. Simular uma chamada à API em voo retornando \`401 invalid_token\` enquanto \`status === 'logging_out'\` e confirmar que o interceptor **não** chama \`refresh()\` nem \`login()\`.
4. Simular falha de rede/503 no \`discover()\` ou \`/revoke\` durante \`logout()\` e confirmar que a sessão local é limpa, \`/revoke\` com falha não bloqueia o redirect, e falha no \`discover()\` tira a SPA de \`logging_out\` sem loop automático.
5. Carregar a rota configurada em \`post_logout_redirect_uri\` sem sessão e confirmar que ela renderiza normalmente sem redirecionar para \`/authorize\`.

### Etapa 27 — Comportamento em múltiplas abas
- **IndexedDB é compartilhado por origem** (todas as abas da SPA veem o mesmo banco), enquanto \`sessionStorage\` é isolado por aba.
- **Estratégia implementada no exemplo (chaves isoladas por aba):** \`dpop.ts\` guarda um identificador único da aba em \`sessionStorage\` (\`identra.dpop_key_id\`) e armazena o par de chaves no IndexedDB sob essa chave, de modo que recarregar a aba reutiliza a mesma chave e o logout em uma aba remove **apenas** a chave daquela aba sem derrubar outras abas.
- **Sincronização opcional de logout entre abas:** se desejar que sair em uma aba encerre também as demais abas abertas da mesma origem, publique um evento via \`BroadcastChannel\` (ou evento \`storage\`) para que as outras abas entrem em estado \`unauthenticated\` / limpem suas sessões locais (respeitando o mesmo cuidado contra corrida com route guards — redirecionando para rota pública em vez de disparar \`login()\`).
- Se a SPA optar por compartilhar tokens entre abas (\`localStorage\` não recomendado para tokens sem coordenação), serialize o refresh com \`navigator.locks\` (Web Locks API) para evitar que duas abas enviem o mesmo refresh token simultaneamente e disparem detecção de reuso (\`invalid_grant\` + revogação da família).`,

		sharedErrorMatrix('frontend'),

		`### Solução de problemas específica de SPA

- **\`invalid_dpop_proof\` no \`/token\` ou \`/userinfo\`:** confira se \`jwk\` contém apenas \`kty, crv, x, y\` (sem \`ext\`), se não há \`kid\` no header externo, se \`htu\` não tem query string/fragmento, se cada requisição gera \`jti\` novo e se o relógio do dispositivo está sincronizado (±5 s).
- **\`401 invalid_dpop_proof\` na API atrás de proxy reverso ou proxy de desenvolvimento:** confira se o \`htu\` assinado pelo frontend corresponde exatamente ao \`expectedHTU\` validado pela API (\`API_PUBLIC_ORIGIN\` + eventual \`API_PUBLIC_BASE_PATH\` + \`pathname\`). Em proxy de dev (ex.: Vite encaminhando \`/api\` para \`http://localhost:38081\`), alinhe \`API_PUBLIC_ORIGIN\` na API ou defina \`VITE_API_PUBLIC_ORIGIN\` (veja Etapa 24).
- **Loop de login ao clicar em Sair (logout volta autenticado):** um route guard ou interceptor disparou \`login()\` ao observar \`session = null\` antes de o navegador navegar para \`end_session_endpoint\`, ou \`post_logout_redirect_uri\` aponta para uma rota protegida. Aplique o estado intermediário \`logging_out\` e \`sessionEpoch\` (veja Etapa 26).
- **\`401\` no \`/userinfo\` ao usar \`oidc-client-ts\`:** na \`v3.1.0\`–\`v3.5.0\`, \`loadUserInfo: true\` envia \`Authorization: Bearer\` (issue \`#2182\`). Desative \`loadUserInfo\` e consulte \`/userinfo\` com \`Authorization: DPoP\` + prova contendo \`ath\`.
- **Login falha na tela do Identra após redirecionar:** cookies bloqueados ou fluxo aberto em outro navegador/aba privada quebram o cookie \`identra_login_binding\` (10 min).
- **Nome/e-mail ausentes no ID token:** comportamento padrão do Identra — leia de \`/userinfo\` ou habilite **Incluir declarações padrão no ID token** no console.`,

		`## 5. Testes e critérios de aceite

Execute os testes automatizados existentes do projeto e adicione testes unitários/integração para o módulo de autenticação (mockando \`fetch\`, \`crypto.subtle\` e \`indexedDB\` — ex. via \`fake-indexeddb\` em Vitest/Jest — quando offline).

### Checklist de validação (critérios de aceite)

- [ ] Projeto analisado: arquitetura, framework, rotas, cliente HTTP, topologia de proxy e regras de negócio preservados sem regressões.
- [ ] Biblioteca OIDC/JOSE (se utilizada) validada contra todos os requisitos do Identra — sem depender de funcionalidades incompatíveis (ex.: \`loadUserInfo: true\` no \`oidc-client-ts\` até v3.5.0).
- [ ] Configuração validada na inicialização; nenhum segredo ou valor fictício hardcoded em produção; tokens e credenciais nunca expostos em logs.
- [ ] Discovery consultado dinamicamente, campos obrigatórios validados e \`doc.issuer === config.issuer\` verificado por igualdade exata.
- [ ] \`/authorize\` envia \`response_type=code\`, \`code_challenge\` (\`S256\`), \`dpop_jkt\` (RFC 7638), \`state\` e \`nonce\`; navegação em janela inteira (sem popup dependente de \`window.opener\`).
- [ ] Callback valida \`state\`, descarta estado pendente em uso único, executa apenas uma vez (seguro em StrictMode), limpa \`code\`/\`state\` da URL imediatamente e valida \`returnTo\` contra *open redirect*.
- [ ] Troca do \`code\` e renovação usam prova DPoP nova (ES256, \`typ: dpop+jwt\`, JWK limpa), tratam \`400 use_dpop_nonce\` + \`DPoP-Nonce\` com retry único, fazem parse defensivo de respostas não JSON e respeitam \`Retry-After\`/timeouts.
- [ ] Chave DPoP P-256 gerada com \`extractable: false\` em IndexedDB com isolamento por aba (e fallback seguro em memória + detecção/recuperação diante da ausência da chave).
- [ ] ID token verificado via JWKS em cache (somente \`ES256\`, \`typ\`, \`kid\`, \`iss\`, \`aud\`, \`azp\`, \`sub\`, \`exp\`, \`iat\`, \`nbf\`, \`nonce\` no login, \`sub\` consistente no refresh e \`auth_time\` com \`max_age\`).
- [ ] \`/userinfo\` envia \`Authorization: DPoP\` + prova com \`ath\`, inspeciona \`WWW-Authenticate\` em \`401\` e verifica \`profile.sub === idToken.sub\`.
- [ ] Renovação serializa chamadas concorrentes, persiste o novo \`refresh_token\` rotacionado, trata \`invalid_grant\` limpando sessão, lida corretamente com ausência de \`refresh_token\` e descarta respostas tardias iniciadas antes de um logout.
- [ ] Cliente HTTP envia \`Authorization: DPoP\` + prova nova com \`ath\` e \`htu\` canônico (alinhado ao backend em acesso direto, proxy reverso, reescrita de caminho e proxy de dev) e diferencia \`401 invalid_token\`, \`401 invalid_dpop_proof\`, \`401 insufficient_user_authentication\`, \`403 insufficient_scope\`, \`403\` local, \`429 Retry-After\` e \`503\`.
- [ ] Logout entra em estado \`logging_out\` bloqueando \`login()\`/refresh/interceptadores, revoga refresh token (*best effort*), limpa estado local com segurança multi-aba, redireciona ao \`end_session_endpoint\` com \`id_token_hint\` e \`post_logout_redirect_uri\` pública, e recupera o estado em caso de falha antes da navegação.
- [ ] Testes cobrem prevenção de loops de login/logout (logout em rota protegida, refresh tardio pós-logout, \`401\` em voo durante logout e retorno em rota pública).
- [ ] Build, typecheck, lint e testes automatizados do projeto executados e passando.`,

		finalReportSection('frontend'),
	].join('\n\n---\n\n');
}
