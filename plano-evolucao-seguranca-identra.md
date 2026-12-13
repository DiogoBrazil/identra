# Evolução da segurança do Identra

> **Documento de planejamento.** O contrato normativo implementado está no [ADR-0010](docs/adr/0010-perfil-de-seguranca-de-clients.md) (perfil de clients) e no [ADR-0011](docs/adr/0011-proxy-reverso-e-tls-do-backend.md) (proxy e TLS). Em caso de divergência, valem os ADRs.

Decisão proposta. Aplicar uma política única a todos os clients de cada realm. Clients confidenciais autenticam-se com private_key_jwt. Todo access token emitido pelos três grants fica vinculado a DPoP. Toda chamada autenticada à API de gerenciamento, inclusive leitura, exige também HTTP Message Signatures. O cadastro de um client determina suas identidades, chaves, audiências e permissões. Nenhum desses campos permite dispensar um controle obrigatório.

O primeiro aceite envolve três consumidores reais do access token: UserInfo, a API de gerenciamento e a API Go do api-to-test. O trajeto SPA → API Go → gerenciamento do Identra exercita duas identidades distintas, duas audiências e os três mecanismos. É o melhor teste de integração disponível nos projetos.

A análise foi estática, sobre o Identra 6cadf34 e o api-to-test 4ca9c6a. Os exemplos abaixo especificam contratos para implementação futura. Nenhum dos projetos foi alterado. Testes de conformidade, benchmarks e varreduras do binário resultante permanecem como critérios de aceite.

## 1. Diagnóstico que orienta a implementação

| Componente | Implementação observada | Consequência para o plano |
|---|---|---|
| Roteamento OIDC | NewMultiRealmHandler configura AuthMethodPrivateKeyJWT: false. O issuer deriva de PublicBaseURL e do slug resolvido. ServeHTTP clona a requisição e altera URL.Path e RawPath antes de entregá-la aos handlers. | Capturar o alvo HTTP público antes dessa transformação. Verificar uma proof contra /token depois da remoção de /realms/{slug} produziria resultado incorreto. Provider (internal/adapters/inbound/oidc/provider.go) |
| Grants | Code e refresh têm handlers próprios quando há store transacional. Em outras configurações existe delegação ao provider. client_credentials tem emissão própria. | Os três caminhos precisam do mesmo controle de entrada. Tornar obrigatórias as dependências transacionais na inicialização e impedir que a ausência delas habilite um caminho alternativo. Grants (internal/adapters/inbound/oidc/grants.go) · Contas de serviço (internal/adapters/inbound/oidc/service_account.go) |
| Autenticação do client | Há validação por segredo. GetKeyByIDAndClientID devolve erro. O SDK instalado tem suporte parcial a assertions, mas a verificação de audiência do perfil JWT e seus tipos DPoP não implementam, por si sós, a política solicitada. O tipo DPoP inspecionado destina-se a OpenID Connect Key Binding experimental e não contém ath. | Reutilizar a infraestrutura OIDC e construir validação específica para cada tipo de mensagem. Ativar uma flag do SDK seria insuficiente. Storage (internal/adapters/inbound/oidc/storage.go) · Verificador instalado (/home/diogo/go/pkg/mod/github.com/zitadel/oidc/v3@v3.53.2/pkg/op/verifier_jwt_profile.go) · Tipos DPoP instalados (/home/diogo/go/pkg/mod/github.com/zitadel/oidc/v3@v3.53.2/pkg/oidc/dpop.go) |
| Tokens e sessões | Usuários podem receber JWT at+jwt ou token opaco que referencia estado no PostgreSQL. Há famílias de refresh, rotação, revogação e verificações de sessão. Contas de serviço recebem JWT por emissor próprio. A introspecção de usuário restringe a divulgação ao proprietário ou a uma audiência autorizada. | Propagar o vínculo por todos os emissores e pelo estado persistido. Preservar as verificações online e a distinção entre token de usuário, token de serviço e ID token. Emissão (internal/adapters/inbound/oidc/tokens.go) · Repositório OIDC (internal/adapters/outbound/postgres/oidc_repository.go) |
| Gestão | O middleware exige Bearer, verifica token de serviço e confere o client, a conta de serviço e a permissão atual, além do escopo do token. As leituras incluem dados de usuários e de configuração. | Tornar obrigatórias as assinaturas também nos GET. Preservar a autorização viva após verificar a identidade do signatário. Handler de gestão (internal/adapters/inbound/http/management/handler.go) |
| Integração externa | A SPA usa Code + PKCE, sessionStorage, renovação desativada e chamadas Bearer. A API Go valida JWT por lestrrat-go/jwx/v3 e JWKS. Seu backend usa Basic para obter um token de serviço e Bearer para ler perfis no Identra. | Há um consumidor independente para validar JWT e um caso M2M real para assinar. Acrescentar introspecção para o caso opaco e persistência antirreplay própria do RS. SPA (/home/diogo/DEV/api-to-test/web/src/auth/oidcConfig.ts) · Validador Go (/home/diogo/DEV/api-to-test/internal/adapters/auth/validator.go) · Client de gestão (/home/diogo/DEV/api-to-test/internal/adapters/identra/management.go) |
| Callbacks | O Identra já emite logout token ES256 e o envia ao RP por um dispatcher com controles contra SSRF. | Tratar esse fluxo como OIDC Back-Channel Logout. Um webhook genérico teria participantes, chaves e requisitos de entrega próprios. Dispatcher (internal/adapters/outbound/httpclient/backchannel_logout.go) |

## 2. Política por natureza do client

| Client | Autenticação no Identra | Chave DPoP e renovação | Assinatura HTTP |
|---|---|---|---|
| SPA pública | client_id, redirect registrado, Code + PKCE S256, state, nonce OIDC e dpop_jkt. Método de autenticação do client none. | Par P-256 por instância de client, WebCrypto, privada não exportável. Refresh público vinculado à mesma chave. | A SPA pode consumir a API de negócio com DPoP. A identidade privilegiada que chama a gestão fica no backend. |
| Mobile público | Mesmo contrato de protocolo da SPA, com navegador externo e redirect adequado à plataforma. | Armazenamento de chaves da plataforma. Perda da chave exige nova autorização. Uma credencial estática distribuída no aplicativo não estabelece confidencialidade. | Operações administrativas M2M usam uma identidade de backend expressamente autorizada. |
| Aplicação web confidencial ou BFF | private_key_jwt no back-channel, Code + PKCE S256 e dpop_jkt. O fluxo do usuário continua sujeito a login, MFA e sessão. | O backend guarda os tokens e a chave DPoP. No BFF, o navegador recebe cookie de sessão Secure, HttpOnly, com política SameSite adequada e defesa CSRF. | Obrigatória quando o backend atua como conta de serviço em rota de gestão. |
| Serviço M2M | private_key_jwt em client_credentials, com conta de serviço ativa, permissões explícitas e audiência de gestão. | Access token DPoP. Nova emissão ao expirar. Não emitir refresh nesse grant. | Obrigatória em todas as operações da API de gerenciamento. |

A SPA do api-to-test pode permanecer pública. O oidc-client-ts 3.5.0 consultado suporta persistência de CryptoKey, vínculo do code e geração de proof por método. O código upstream gera a chave privada com extractable=false. Isso evita exportação pela API WebCrypto, mas JavaScript malicioso executando na origem ainda pode solicitar assinaturas. Para aplicações que precisam manter tokens e operações de chave fora do contexto do navegador, a alternativa é o BFF. A demonstração deve preservar a SPA para testar o caso público e manter as chaves de serviço exclusivamente no processo Go. Documentação DPoP do client (https://github.com/authts/oidc-client-ts/blob/v3.5.0/docs/protocols/demonstrating-proof-of-possession.md) · Geração de chaves (https://github.com/authts/oidc-client-ts/blob/v3.5.0/src/utils/CryptoUtils.ts) · OAuth para aplicações nativas (https://www.rfc-editor.org/rfc/rfc8252.html)

## 3. Matriz definitiva por endpoint e fluxo

A tabela usa {issuer} para a origem pública configurada seguida de /realms/{slug}. O perfil de gestão exige chave HTTP cadastrada para o mesmo realm e client autenticado, assinatura ecdsa-p256-sha256, proof DPoP com ath, token destinado à gestão e permissão vigente. As regras exatas dos componentes assinados estão na seção 6.

| Endpoint ou fluxo | HTTP Message Signatures | Identidade, validações e justificativa |
|---|---|---|
| Discovery e JWKS públicos | Não aplicável | Leitura pública por HTTPS, issuer conhecido e chaves do realm. Exigir identidade do leitor inviabilizaria o bootstrap dos consumidores. Publicar apenas capacidades efetivamente disponíveis. |
| Login, MFA, consentimento e administração humana por cookie | Não aplicável | Manter autenticação de usuário ou administrador, proteção de sessão, origem administrativa e CSRF. Uma chave de conta de serviço no navegador alteraria a fronteira de confiança. |
| /authorize e retorno pelo navegador | Não aplicável | PKCE S256, dpop_jkt, redirect registrado, state e nonce conforme o fluxo. O agente de usuário participa da navegação. RFC 9421 só protegeria os componentes efetivamente assinados pelo remetente. |
| POST /token — code, refresh e client credentials | Não aplicável | DPoP em todos os casos e assertion em todos os confidenciais. Assinar o formulário inteiro daria integridade adicional após terminação de TLS, mas imporia uma terceira convenção de chaves e canonicalização aos SDKs, inclusive públicos. No contrato aprovado, o proxy pertence à fronteira confiável, preserva o corpo e a conexão interna é protegida. |
| POST /introspect | Não aplicável | RS confidencial com private_key_jwt. Identra verifica o direito de introspectar aquele token. O token consultado é objeto da consulta. Exigir a chave DPoP do usuário impediria o RS de introspectar por conta própria. HTTP Signatures agregaria proteção do formulário em trânsito por intermediário, com o mesmo custo de interoperabilidade do token endpoint. |
| POST /revoke | Não aplicável | Confidencial apresenta assertion. Para client público, manter identificação e verificação de propriedade nos tipos de token aceitos. Preservar a semântica de resposta da revogação e impedir revogação entre clients. A revogação não dá acesso ao recurso protegido. |
| UserInfo | Não aplicável | Exigir access token DPoP de usuário e proof com ath, incluindo nas variantes GET/POST suportadas. Somente aceitar apresentação pelo header na política proposta. Preservar escopos, estado do token e sessão. Uma chave HTTP registrada excluiria SPAs ou criaria uma identidade adicional sem benefício proporcional. |
| Gestão GET /api/v1/{users,clients,realm} e sub-recursos | Obrigatória | Perfil de gestão, inclusive para filtros e paginação. Assinar destino, query, autorização e proof protege a seleção do recurso e as credenciais após terminação TLS. O backend do api-to-test já realiza uma dessas leituras. |
| Gestão POST, PATCH, DELETE e demais mutações | Obrigatória | Perfil de gestão mais integridade dos bytes e do tipo do conteúdo quando presente. Inclui criação, atualização, desativação, exclusão e futuras operações de chaves que forem expostas nessa API. Métodos e rotas novas entram na política pelo roteador de gestão. |
| API de negócio do api-to-test, SPA → Go | Não aplicável | O usuário apresenta DPoP com ath. O RS valida audiência própria e autorização do usuário. O POST /api/v1/users local não transforma a SPA em conta administrativa do Identra. |
| M2M, Go do api-to-test → gestão | Obrigatória | É o caso concreto do perfil M2M. Usar o access token de serviço, a chave DPoP desse token e a chave HTTP do serviço. Proibir encaminhar o access token da SPA. |
| Logout iniciado pelo RP, callback do login e front-channel | Não aplicável | Manter os contratos OIDC, validação de redirects, estado e proteção de encerramento já existentes. |
| Back-channel logout emitido pelo Identra | Não aplicável | O logout_token já é uma declaração assinada destinada ao RP. Preservar validação do JWT pelo destinatário e proteção SSRF no envio. Exigir assinatura HTTP adicional obrigaria alterações nos RPs para um benefício marginal neste fluxo. |
| Webhooks genéricos enviados ou recebidos | Não aplicável neste ciclo | Não foi identificado um contrato de webhook genérico a proteger. Para um futuro remetente Identra será necessária chave de saída própria, cadastro do destinatário e política de retry. Para um futuro receptor será preciso cadastrar a identidade do remetente, verificar digest e tratar duplicação da entrega. Não reutilizar a chave do realm para nenhum dos dois. |
| Respostas HTTP | Não aplicável neste ciclo | TLS protege a resposta no contrato de implantação. Não foi identificado consumidor que precise verificar uma resposta depois do transporte ou através de intermediário fora dessa fronteira. Preservar os objetos que já têm assinatura própria, como ID token e access token JWT. |
| Preflight CORS | Não aplicável | OPTIONS apenas negocia acesso da origem permitida. A requisição efetiva passa por todos os controles da rota. |

A ausência de assinatura HTTP nos endpoints OAuth é uma decisão de interoperabilidade deste perfil. private_key_jwt autentica o client, e DPoP vincula a apresentação ao método e ao destino. Nenhum deles assina o formulário OAuth inteiro. Uma implantação com terminação TLS não confiável ficaria fora das premissas desta matriz. RFC 9421, modelo de segurança (https://www.rfc-editor.org/rfc/rfc9421.html#section-7) · RFC 9449 (https://www.rfc-editor.org/rfc/rfc9449.html) · Introspecção (https://www.rfc-editor.org/rfc/rfc7662.html) · Revogação (https://www.rfc-editor.org/rfc/rfc7009.html)

## 4. Private Key JWT

1. O operador do client gera uma chave P-256 no ambiente da aplicação. Cadastra no Identra a JWK pública, kid e finalidade client_auth. A chave privada permanece com o client. Rejeitar material privado, chave simétrica, curva incorreta, ponto inválido e metadados alg, use ou key_ops incompatíveis. Resolver chaves exclusivamente pelo cadastro local. Não buscar jku, x5u ou certificados apontados pela requisição.
2. O client envia formulário com client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer e client_assertion. Quando client_id também estiver presente, ele deve coincidir com a identidade assinada. Aceitar exatamente uma instância dos parâmetros de segurança. Credenciais conflitantes ou Basic produzem rejeição.
3. Exigir JWS compacto único, header protegido alg=ES256, typ=client-authentication+jwt e kid. Usar a identidade declarada antes da verificação apenas para localizar uma candidata no realm da rota. Após verificar a assinatura, exigir iss=sub=client_id, client confidencial ativo e chave ativa para aquela finalidade.
4. Exigir aud com um único valor lógico, idêntico ao issuer do realm por comparação de string. Aceitar a representação JWT em string ou lista unitária. Rejeitar URL de endpoint, audiência extra, normalização de barra final e outro realm. Exigir iat, exp, jti e validar nbf quando apresentado. Perfil inicial proposto: 0 < exp−iat ≤ 60 s, tolerância de relógio de 5 s, datas coerentes e identificador com tamanho limitado.
5. Consumir jti atomicamente antes de conceder a operação, no espaço (realm, client, client_assertion), compartilhado por token, introspecção e revogação. Uma assertion usada em /token não pode voltar a ser aceita em /introspect. Cada retry gera nova assertion.
6. O resultado é uma identidade autenticada, sem permissões implícitas. O grant, a introspecção ou a revogação continuam sujeitos às verificações próprias. Em client_credentials, exigir também conta de serviço e limitar os escopos às permissões atribuídas.

Compatibilidade normativa. A RFC 10070 exige audiência exclusiva e recomenda o typ para o emissor. Ela também desaconselha expressamente que o servidor rejeite uma assertion apenas pela ausência desse tipo, pelo impacto nos clients existentes. O Identra adotará a restrição mais forte solicitada pelo projeto, documentada como requisito local. Um SDK que fixe typ=JWT, omita typ ou imponha o token endpoint como aud precisará de configuração, de um assinador extensível ou de um client compatível. O critério de aceite inclui um emissor independente configurado com os valores corretos. Nenhum grant precisa conservar Basic para funcionar. RFC 10070, seção 4 (https://www.rfc-editor.org/rfc/rfc10070.html#section-4) · RFC 7523 (https://www.rfc-editor.org/rfc/rfc7523.html) · JWT BCP (https://www.rfc-editor.org/rfc/rfc8725.html)

This Mermaid diagram exceeds the terminal renderer's size limits.
sequenceDiagram
    participant C as Client confidencial
    participant I as Identra no realm da rota
    participant P as PostgreSQL
    C->>I: Formulário + assertion ES256
    I->>P: Resolver client e chave pública por finalidade e kid
    I->>I: Verificar assinatura, tipo, identidade, audiência e prazos
    I->>P: Consumir jti único
    alt autenticação e autorização válidas
        I->>I: Executar grant, introspecção ou revogação
        I-->>C: Resposta do endpoint
    else erro, conflito ou persistência indisponível
        I-->>C: Rejeição sem concessão
    end

## 5. DPoP no emissor e nos resource servers

| Etapa | Contrato |
|---|---|
| Autorização | Exigir dpop_jkt juntamente com PKCE S256 no Code Flow. Validar representação de um thumbprint SHA-256 e persistir no pedido que origina o code. Na troca, comparar com a chave da proof antes de consumir o code. PKCE e DPoP comprovam posses diferentes. |
| Proof para /token | Aceitar um único header DPoP com JWS compacto, typ=dpop+jwt, alg=ES256 e JWK pública P-256 no header protegido. Verificar assinatura, jti, iat, htm=POST, htu público e nonce quando exigido. A assertion do confidencial e a proof têm verificadores, tipos e chaves distintos. |
| Emissão | Calcular jkt=BASE64URL(SHA-256(JWK canônica RFC 7638)). JWT de usuário e de serviço recebem cnf:{"jkt":"..."}. Token opaco referencia registro com o mesmo vínculo. Resposta traz token_type=DPoP, inclusive em renovações. Não adicionar o vínculo ao ID token por efeito colateral. |
| Refresh público | Vincular a família de refresh à chave DPoP original. Exigir proof nova pela mesma chave, assim como o client correto. Preservar rotação e detecção de reutilização. Proof incorreta não pode consumir refresh válido nem provocar revogação da família por um terceiro. Perda da chave requer novo Code Flow. |
| Refresh confidencial | Autenticar com nova assertion e exigir nova proof para o novo access token. O refresh continua vinculado ao client autenticado. A RFC 9449 distingue esse caso do refresh público: o confidencial pode apresentar uma nova chave DPoP na renovação. Isso permite rotação da chave de apresentação sem transferir o refresh a outro client. |
| Client credentials | Emitir JWT de serviço DPoP destinado à gestão. Conservar TTL, escopos e validação viva do client. O ciclo termina com expiração e nova emissão. |
| Uso no RS | Exigir Authorization: DPoP <access_token> e header DPoP. Autenticar o token por assinatura e claims ou por introspecção autorizada. Exigir cnf.jkt, verificar proof, chave, htm, htu, tempo, jti e ath=BASE64URL(SHA-256(bytes ASCII do access token recebido)). Consumir replay e aplicar autorização do recurso. Rejeitar Bearer, mesmo quando o token é criptograficamente válido. |
| Introspecção | Para token ativo e chamador autorizado, devolver o vínculo cnf.jkt, tipo de apresentação DPoP, audiência, identidade, escopos e prazos aplicáveis. Preservar active:false sem detalhes para token inativo ou fora da visibilidade. Manter explícito o suporte aos tipos consultáveis: o serviço de gestão pode verificar seu JWT localmente, sem depender de uma extensão silenciosa da introspecção de usuários. |
| UserInfo | Integrar a verificação antes da liberação de atributos. Validar estado online do token de usuário e reutilizar a composição atual de claims. Token de conta de serviço não obtém perfil de usuário. |

Freshness e nonce. Adotar inicialmente proof com iat de até 60 s, tolerância futura de 5 s e consumo persistente de jti. Para reduzir o risco de proofs pré-geradas, usar desafio de nonce do servidor no token endpoint; o client deve suportar use_dpop_nonce e DPoP-Nonce, criar proof nova e renovar a assertion no retry. Gerar nonce aleatório, com validade curta de 60 s, associado ao realm, papel AS e chave da proof validada; armazenar digest e permitir uso concorrente dentro da janela com jti distintos. Só emitir desafio após validar formato, assinatura e limites de entrada. Nos RS do primeiro ciclo, exigir janela e replay persistente; documentar o risco residual de pré-geração e suportar no client o desafio de um RS independente. Manter nonces por origem e papel AS/RS. Nunca enviar ao AS o nonce recebido de outro RS. RFC 9449, seções 5–9 e 11 (https://www.rfc-editor.org/rfc/rfc9449.html) · JWK Thumbprint (https://www.rfc-editor.org/rfc/rfc7638.html) · JWT Access Token Profile (https://www.rfc-editor.org/rfc/rfc9068.html)

This Mermaid diagram exceeds the terminal renderer's size limits.
sequenceDiagram
    participant U as SPA ou aplicação web
    participant I as Identra
    participant R as UserInfo ou API independente
    U->>I: authorize com S256 e dpop_jkt
    I-->>U: Code após login, MFA e consentimento aplicáveis
    U->>I: Code + verifier + proof e autenticação quando confidencial
    I-->>U: Desafio de nonce quando necessário
    U->>I: Nova proof e credenciais de uso único
    I-->>U: Access token DPoP e refresh quando autorizado
    U->>R: Authorization DPoP + proof nova com ath
    R->>R: Verificar token, vínculo, destino, replay e autorização
    R-->>U: Recurso autorizado
    U->>I: Refresh + nova proof e autenticação aplicável
    I-->>U: Novo access token DPoP

Contrato de terceiros. O emissor atesta cnf.jkt. Cada RS controla sua origem pública, relógio, audiência, escopos, confiança no issuer e armazenamento antirreplay compartilhado por suas réplicas. Verificar apenas o JWT via JWKS deixa de fora a prova de posse. Introspectar apenas active tem a mesma limitação. Uma API que aceita Bearer ou ignora cnf não oferece a garantia DPoP. A validação offline também conserva a janela já existente entre revogação e expiração do JWT. RFC 9449, seção 7 (https://www.rfc-editor.org/rfc/rfc9449.html#section-7)

## 6. Perfil HTTP Message Signatures para gestão e M2M

| Item | Regra obrigatória |
|---|---|
| Mensagem | Uma assinatura identificável no perfil de gestão, com pareamento inequívoco entre Signature-Input e Signature. Interpretar como Structured Fields. Rejeitar duplicidade, ambiguidade, campo obrigatório ausente e parâmetros incompatíveis com o perfil. |
| Componentes comuns | Cobrir @method, @scheme, @authority, @path, @query, authorization e dpop. Cobrir @query inclusive na forma que a RFC define para query ausente. Verificar a lista coberta, além da validade matemática da assinatura. |
| Corpo | Quando a rota aceita corpo, exigir content-type e content-digest cobertos. Usar Content-Digest: sha-256=:…: e comparar com SHA-256 dos bytes efetivamente recebidos, antes do parse JSON. Rejeitar corpo inesperado em rota sem corpo. Restringir a codificação de conteúdo à representação admitida pelo perfil. |
| Parâmetros | Exigir keyid, alg="ecdsa-p256-sha256", created, expires, nonce e tag de perfil publicada, por exemplo identra-management. Limitar validade a 60 s com tolerância de 5 s. O algoritmo e a finalidade permitidos vêm da política e do cadastro. |
| Identidade | Resolver a chave HTTP por realm, client autenticado, finalidade http_signature e keyid. O signatário deve coincidir com a identidade do token de serviço. Não usar a JWK autocontida da proof DPoP como chave de autorização administrativa. |
| Execução | Limitar cabeçalhos e corpo, verificar token/proof, assinatura, cobertura e digest, consumir identificadores e conferir permissões atuais antes de chamar o handler. Manter o corpo validado disponível para uma única interpretação pelo handler. |
| Erros | Distinguir credencial ausente ou inválida, permissão insuficiente, corpo excessivo e indisponibilidade de persistência. Devolver erros estáveis; não expor base da assinatura, token, chaves candidatas ou detalhes da comparação. |

Replay e idempotência são controles distintos. Um nonce já apresentado deve falhar mesmo se o corpo for igual. Um cliente legítimo pode repetir o mesmo comando com nonce e proof novos após perder a resposta. Para criação e outras mutações não naturalmente idempotentes, exigir identificador de operação coberto pela assinatura, persistir a chave por realm, ator e operação e comparar o digest semântico da requisição. Mesmo identificador com conteúdo diferente deve falhar; a repetição legítima não repete o efeito. Não persistir respostas com credenciais em claro para implementar idempotência. A retirada da antiga rotação de secrets elimina uma operação sensível desse grupo.

A RFC 9421 define a base e os componentes, a RFC 9530 define o digest e a RFC 9651 especifica Structured Fields. Usar uma implementação de protocolo e vetores publicados, inclusive erratas verificadas. URL.Query().Encode(), concatenação manual de headers e reserialização JSON mudariam a mensagem verificada. RFC 9421 com erratas incorporadas (https://www.rfc-editor.org/rfc/inline-errata/rfc9421.html) · RFC 9530 (https://www.rfc-editor.org/rfc/rfc9530.html) · RFC 9651 (https://www.rfc-editor.org/rfc/rfc9651.html) · Semântica HTTP (https://www.rfc-editor.org/rfc/rfc9110.html)

This Mermaid diagram exceeds the terminal renderer's size limits.
sequenceDiagram
    participant A as Backend api-to-test
    participant T as Token endpoint
    participant G as Gestão Identra
    A->>T: Client credentials + assertion da aplicação + proof DPoP
    T-->>A: JWT de serviço com cnf.jkt e audiência de gestão
    A->>G: Token DPoP + proof com ath + assinatura HTTP com chave de gestão
    G->>G: Verificar os três vínculos, cobertura, digest e replay
    G->>G: Conferir conta ativa, escopo e permissão atual
    G-->>A: Resposta da operação autorizada

## 7. Arquitetura, dados e ciclo das chaves

Domínio e aplicação. Representar finalidade da chave, referência de client no realm, estado da chave, confirmação DPoP e identidade autenticada. O caso de uso de autenticação de client retorna identidade verificada. O de apresentação DPoP recebe método, URI pública, papel AS/RS e token quando aplicável. O adaptador de assinatura HTTP opera sobre a requisição original. A autorização continua em casos de uso próprios. Compartilhar relógio, validação P-256, armazenamento antirreplay e resolução de chaves; manter regras distintas para assertion, proof, access token e logout token.

Persistência proposta.

| Estrutura | Dados e garantias |
|---|---|
| Chaves públicas de client | realm_id, referência interna do client, propósito, kid, JWK pública validada, thumbprint de 32 bytes, criação, vigência e revogação. FK composta para o client no mesmo realm. Unicidade de (realm, client, finalidade, kid). Impedir recadastro do mesmo material para autenticação e assinatura HTTP no realm. Não reciclar kid revogado. |
| Pedido de autorização | Registrar o dpop_jkt validado. Preservar a ligação até a troca transacional do code. |
| Access tokens e família de refresh | Persistir jkt nos registros de access de usuário. Nas famílias públicas, exigir o binding pela chave. Nas confidenciais, manter o vínculo com o client e registrar a chave de cada novo access token. O JWT de serviço autocontido carrega o próprio cnf. |
| Replay | Chave única sobre realm, finalidade, identidade de escopo e digest do identificador. Para assertion, escopo no client; para DPoP, na chave e no verificador lógico; para assinatura HTTP, no client e chave HTTP. Não particionar a unicidade por horário ou instância. Índice separado de expiração. |
| Nonces DPoP emitidos | Digest, realm, papel, vínculo com a chave e expiração. Este estado suporta desafio do servidor; a tabela de replay continua impedindo reapresentação da proof. |
| Operações idempotentes | Identidade do comando, digest, estado e referência ao resultado permitido. Unicidade por realm, ator, operação e identificador. Efeito e registro concluído na mesma transação. |

Aplicar RLS e WITH CHECK seguindo o mecanismo de contexto de realm do projeto. Exercitar com o papel real de runtime. A limpeza em lotes deve usar o modelo de privilégios de manutenção existente. Usar INSERT ... ON CONFLICT DO NOTHING RETURNING com constraint única como decisão de aceitação. Conflito é replay; erro de banco ou timeout é indisponibilidade e bloqueia a operação. Manter registros até o último instante em que o verificador poderia aceitar a mensagem, incluindo tolerância e margem de limpeza. Um processo reiniciado encontra o mesmo estado.

Ordem das transações. Uma autenticação ou proof válida apresentada pode ser consumida mesmo quando uma etapa posterior falha. Documentar retry com credenciais novas. Separar esse consumo do rollback da operação de negócio impede que o rollback reabra a janela de replay. Manter code, refresh, tokens resultantes e revogação por reuso sob as garantias transacionais atuais. Revalidar o estado da chave e do client na fronteira de aceitação, com locks compatíveis com a transação de revogação. O aceite de concorrência deve demonstrar uma ordem observável entre autenticação e revogação, sem cache positivo que estenda a vigência da chave.

Separação e recuperação.

- O realm continua assinando tokens com suas próprias chaves, publicadas no JWKS do emissor. A Master Key continua protegendo os materiais que já dependem dela. O cadastro de JWK pública e o replay não requerem outra Master Key. Preservar ES256, AES-256-GCM, SHA-256, HKDF-SHA256, HMAC-SHA256, Argon2id e crypto/rand nos respectivos usos existentes.
- A aplicação mantém chaves distintas para autenticação, apresentação DPoP e assinatura HTTP. No cadastro, comparar thumbprints com material local de outras finalidades; na emissão confidencial e na gestão, rejeitar reutilização observável entre chaves apresentadas e cadastradas. Nos clients públicos, o emissor não consegue provar a origem física ou a não exportabilidade de uma chave.
- Para rotação planejada, cadastrar nova pública, testar seu kid, mudar o assinador do client e revogar a anterior. Para incidente, revogar imediatamente a chave e avaliar também sessões, famílias e tokens já emitidos. Revogar uma chave de autenticação bloqueia novas assertions; isso, isoladamente, não invalida todos os access tokens existentes em RS offline.
- Para a chave DPoP pública perdida ou comprometida, encerrar a família/sessão correspondente e autorizar novamente. Para confidenciais, autenticação válida permite renovar com outra chave DPoP. Tokens antigos só podem ser apresentados conforme seu cnf e permanecem sujeitos à política de expiração e revogação do RS.

Administração. Exibir a política efetiva do realm como obrigatória. Oferecer cadastro de JWK pública, inspeção de kid e thumbprint, sobreposição de vigência, revogação e trilha de auditoria. O primeiro cadastro ocorre pela interface administrativa humana já autenticada na origem administrativa, evitando dependência circular de uma assinatura HTTP ainda sem chave. Aplicar permissões explícitas para alterações de credenciais e impedir autoelevação por uma conta com mera leitura ou edição ordinária de client. Descontinuar criação, exibição e rotação de secrets de client no console, API e OpenAPI.

## 8. Implantação, discovery e contrato HTTP

1. Capturar no ingresso a origem pública configurada, caminho escapado original e query recebida antes da remoção do prefixo do realm. DPoP usa URI sem query nem fragmento e método efetivo. HTTP Message Signatures usa os componentes RFC 9421, inclusive query. Manter as duas derivações separadas.
2. Configurar o proxy para preservar método, autoridade pública, caminho e escapes, query, bytes do corpo e headers envolvidos. Exigir proteção de transporte até a fronteira de verificação, bloquear acesso direto não autorizado ao backend e remover headers encaminhados fornecidos pelo consumidor. Autorizar proxies por configuração explícita. Forwarded, X-Forwarded-* e Host arbitrários não definem o issuer.
3. Rejeitar alvos ambíguos que proxy e aplicação possam interpretar de maneiras diferentes. Cobrir porta, barras duplicadas, segmentos especiais, escapes, parâmetros repetidos e query vazia. Preservar origem administrativa e cookies administrativos em sua própria fronteira.
4. No discovery, publicar private_key_jwt, algoritmos de autenticação efetivos, suporte a ES256 em dpop_signing_alg_values_supported, S256 e os grants realmente implementados. Declarar none onde represente o client público. Atualizar os metadados específicos de introspecção/revogação conforme o suporte real e eliminar anúncio de Basic. Documentar assinatura HTTP na OpenAPI de gestão e nos guias de integração.
5. Em Identra e api-to-test, ajustar CORS para as origens registradas, permitir DPoP e Authorization e expor DPoP-Nonce e WWW-Authenticate quando consumidos pelo navegador. Evitar retry automático ilimitado; um desafio válido permite nova tentativa controlada, com proof nova. O chamador deve preservar separadamente estado de nonce do AS e de cada RS.

## 9. Dependências e exemplos de integração

| Recurso | Decisão e evidência |
|---|---|
| Go padrão | Usar crypto/rand, ecdsa, P-256, SHA-256, encoding/base64, comparações apropriadas e net/http. Usar x509 apenas no lado que precise ler formato de chave compatível. Manter limites de cabeçalhos e corpo, deadlines e cancelamento já na entrada. Documentação Go (https://pkg.go.dev/crypto) |
| go-jose/v4 v4.1.9 | Reutilizar para JWS/JWK e thumbprint. O Context7 confirmou (*JSONWebKey).Thumbprint(crypto.Hash) nessa versão. A versão fixada é posterior à correção v4.1.5 registrada em GO-2026-6811. Isso cobre esse aviso específico; o grafo final requer nova varredura. API v4.1.9 (https://pkg.go.dev/github.com/go-jose/go-jose/v4@v4.1.9) · OSV (https://osv.dev/vulnerability/GO-2026-6811) |
| zitadel/oidc/v3 v3.53.2 | Manter provider, rotas e funções OIDC adequadas. A consulta Context7 não retornou documentação específica suficiente para o perfil pretendido; a avaliação de suporte baseou-se também no código instalado. Validar uma única vez as credenciais e passar a identidade verificada ao grant, sem produzir segredo sintético para adaptar o SDK. Manifesto (go.mod) |
| pgx/v5, PostgreSQL e migrations existentes | Reutilizar transações, constraints, RLS e limpeza. Não há necessidade demonstrada de Redis. O RS independente pode usar seu SQLite com constraint única persistente para o aceite local; instalações distribuídas de terceiros precisam de estado consistente entre todas as suas réplicas. |
| yaronf/httpsign | Primeira candidata para o Identra. A documentação consultada expõe NewP256Signer e NewP256Verifier, permite campos obrigatórios e o projeto declara vetores da RFC. A versão exibida em pkg.go.dev foi v0.7.0. Avaliar a tag exata, inclusive go.mod, dependências transitivas, histórico de releases, advisories e comportamento do digest; o README de main cobre funcionalidades adicionais que não precisamos. API (https://pkg.go.dev/github.com/yaronf/httpsign) · Repositório (https://github.com/yaronf/httpsign) |
| common-fate/httpsig | Segunda implementação para interoperabilidade. A v0.2.1 declara Go 1.22.1 e dunglas/httpsfv. Oferece diretório de chaves, backend de nonce e proteção de leitura do corpo. Validar a política de remoção de headers não assinados antes de integrá-la a middleware que dependa deles. Não usar seu exemplo de nonce em memória como controle distribuído. Repositório (https://github.com/common-fate/httpsig) · Manifesto da tag (https://github.com/common-fate/httpsig/blob/v0.2.1/go.mod) |
| jwx/v3 e oidc-client-ts do api-to-test | Preservar implementações independentes para validar JWT/DPoP e testar comportamento do navegador. Configurar vínculo do code explicitamente, fornecer método real à proof e usar URI apropriada sem query/fragmento. Manifesto Go externo (/home/diogo/DEV/api-to-test/go.mod) · Client OIDC (https://github.com/authts/oidc-client-ts/blob/v3.5.0/docs/protocols/demonstrating-proof-of-possession.md) |

Critério de seleção da biblioteca HTTP. A primeira candidata só entra no manifesto após compilar com a toolchain do projeto e passar pelos vetores, digest real, mensagem adulterada, campos ausentes, nonce externo, limites e testes cruzados. Se apenas a segunda passar, adotá-la. Se ambas falharem, bloquear a fase e apresentar a incompatibilidade para decisão. Não implementar um canonicalizador próprio. Esta etapa não certificou ausência de vulnerabilidades nem executou uma compilação com essas dependências. Go Vulnerability Management (https://go.dev/doc/security/vuln/)

Exemplo Go — cálculo do vínculo após validação da JWK pública P-256.

func thumbprintJKT(publicKey *jose.JSONWebKey) (string, error) {
    digest, err := publicKey.Thumbprint(crypto.SHA256)
    if err != nil {
        return "", err
    }
    return base64.RawURLEncoding.EncodeToString(digest), nil
}

func accessTokenHash(rawAccessToken string) string {
    digest := sha256.Sum256([]byte(rawAccessToken))
    return base64.RawURLEncoding.EncodeToString(digest[:])
}

Exemplo Go — ordem das operações no client de gestão. Os métodos prover e messageSigner abaixo representam os adaptadores propostos. O request já deve conter o corpo final e seu Content-Type.

req.Header.Set("Authorization", "DPoP "+accessToken)

proof, err := prover.ForResource(req.Context(), req.Method, publicURI, accessToken)
if err != nil {
    return err
}
req.Header.Set("DPoP", proof)

// Calcula o Content-Digest quando aplicável e assina os componentes obrigatórios.
if err := messageSigner.SignManagementRequest(req); err != nil {
    return err
}

No RS, o contrato Go deve receber o *http.Request e a URI pública confiável. O contrato atual Validate(ctx, rawToken) pode permanecer como etapa interna de validação do JWT, mas não dispõe do método, destino ou proof necessários à decisão de acesso. Só construir o principal autorizado depois de conferir token, proof, replay e política da rota.

## 10. Ameaças e limites das garantias

| Ameaça | Mitigação e risco residual |
|---|---|
| Roubo de access token | DPoP obrigatório no emissor e em cada RS; ath, chave e destino verificados. Comprometimento simultâneo da chave ou controle do processo que assina ainda permite uso. |
| Reapresentação paralela em réplicas | Constraint única e consumo atômico. Limitar relógio e TTL. Perda de conectividade com o store bloqueia aceitação. |
| Confusão entre JWTs ou algoritmos | Verificadores separados por finalidade, tipo, algoritmo, origem da chave e claims. Nunca usar JWKS do realm para autenticar assertions de client. |
| Troca de realm, client ou credencial | Realm derivado da rota, issuer fixo, FKs compostas, RLS, audiência e vínculo do signatário. A assinatura HTTP cobre Authorization e DPoP. |
| Alteração de método, caminho, query ou corpo | DPoP cobre método e URI definida pela RFC. Na gestão, HTTP Signatures cobre também query e headers; o digest é recalculado sobre o corpo. Alterar somente a query em um recurso protegido exclusivamente por DPoP não invalida a proof por esse motivo. |
| Replay após rollback ou timeout de rede | Consumo de credenciais de uso único com semântica explícita de retry; idempotência da operação com estado próprio. Reconhecer que uma conexão perdida pode ocultar do client uma operação concluída. |
| Exaustão de CPU, conexões ou tabelas | Rejeitar entradas excessivas antes da criptografia; limitar por IP, realm e identidade verificada; inserir replay somente após validação criptográfica; limitar desafios, tamanho e validade dos identificadores; usar timeouts e limpeza em lotes. |
| Chave comprometida ou revogada durante a requisição | Estado autoritativo no banco e ordem transacional definida. Permissões vivas na gestão. Procedimento de incidente distingue chave de autenticação, chave HTTP, chave DPoP e chave do emissor. |
| XSS ou backend comprometido | Chave não exportável reduz extração. Código executado na origem ainda pode usar a chave. BFF reduz exposição dos tokens no navegador; exige defesa de cookies e CSRF. |
| Dados sensíveis em logs | Registrar evento, realm, referência interna do client, finalidade, resultado e motivo categórico. Redigir Authorization, DPoP, assertions, assinaturas, nonces, bases de assinatura e corpo sensível em aplicação, proxy e tracing. |

As referências de segurança adotadas incluem o OAuth Security BCP e as boas práticas específicas de JWT. O FAPI 2.0 é referência comparativa para sender-constraining e interoperabilidade. O escopo deste plano não sustenta uma declaração de conformidade ou certificação FAPI. RFC 9700 (https://www.rfc-editor.org/rfc/rfc9700.html) · RFC 8725 (https://www.rfc-editor.org/rfc/rfc8725.html) · OpenID Connect Core (https://openid.net/specs/openid-connect-core-1_0.html) · FAPI 2.0 Security Profile (https://openid.net/specs/fapi-security-profile-2_0.html)

## 11. Testes, interoperabilidade e operação

Testes obrigatórios.

| Camada | Evidência de aceite |
|---|---|
| Unidade e vetores | Assertions válidas; tipo ausente ou incorreto; audiência exclusiva e audiência extra; iss/sub divergentes; chave revogada, privada ou de outro client; nbf, futuro, expiração e limites; tipos JWT cruzados. Vetores RFC 7638, 9421 e 9530, incluindo assinatura ECDSA verificada por implementação independente. |
| DPoP | Matriz code/refresh público e confidencial e client credentials; usuário JWT e opaco, serviço JWT; falta de proof, Bearer, ath ausente/incorreto, chave diferente, método ou URI divergente, nonce de outra origem, retry do desafio, replay e perda da chave. Testar explicitamente a troca legítima de chave na renovação confidencial. |
| RFC 9421 | Pedido legítimo com e sem corpo, query vazia e repetida; variação de método, autoridade, caminho, query, conteúdo, credenciais ou proof; digest assinado mas incompatível com os bytes; assinatura válida que omite componente obrigatório; corpo inesperado; assinatura por chave de outro client. |
| PostgreSQL e concorrência | Duas instâncias com o mesmo banco, sincronizadas para apresentar a mesma credencial. Exatamente uma aceitação. Repetir após reinício de uma instância, sob rotação/revogação e em fronteiras de tempo. Simular indisponibilidade, rollback de emissão e falha após commit. Exercitar RLS com papel de runtime e tentativas entre dois realms. |
| E2E independente | SPA realiza login e renovação, chama UserInfo e acessa API Go por DPoP. API Go valida JWT via jwx e token opaco via introspecção autenticada. Backend usa conta de serviço separada para obter token e assinar leitura de perfil. Testar uma escrita de gestão com fixture e permissão específicas, sem ampliar os privilégios permanentes da conta de leitura. |
| Proxy e navegador | TLS no proxy, encaminhamento até o backend e origem administrativa separada. Testar host encaminhado forjado, escaping, porta, query, conteúdo e headers preservados, preflight e leitura do nonce. Repetir com alteração controlada no proxy e conferir rejeição onde o componente é protegido. |
| Regressão | Cobrir MFA, SSO, logout, consentimento, redirect, escopos, PKCE, TTLs, rotação de refresh, revogação, redução de permissões, distinção de ID/access token, claims e isolamento. Rejeição de Basic, Bearer e requisição de gestão sem assinatura são mudanças esperadas. Alterar o sujeito, a audiência legítima, a autorização ou a atomicidade seria regressão. |
| Ferramentas | go test, integração com PostgreSQL real, go test -race, go vet, fuzzing dos parsers e de URI/headers, govulncheck por módulo e binário, verificação do lockfile do frontend e advisories OSV/Go. Comparar clientes independentes; testes assinando e verificando tudo com o mesmo código são insuficientes. |

Custo esperado. Cada requisição DPoP exige uma verificação ES256 de proof e uma escrita antirreplay. Gestão acrescenta outra verificação ES256, verificação do token e hash linear nos bytes do corpo. Um token de serviço em cache economiza emissão; nenhuma proof ou assinatura de requisição pode ser reutilizada. Em gestão, os dois consumos antirreplay podem usar a mesma transação e ida ao banco após as verificações. No caminho opaco externo, incluir no benchmark o custo da introspecção autenticada.

Capacidade e observabilidade. Dimensionar a tabela por credenciais aceitas/s × retenção efetiva, somando separadamente DPoP, assertions e assinaturas HTTP. Por exemplo, 100 chamadas de gestão/s, com duas entradas por chamada e 90 s de retenção, representam aproximadamente 18 mil entradas vivas, antes de somar tráfego de emissão, índices e atraso do coletor. Medir p50/p95/p99, CPU, alocações, leituras do corpo, conexões do pool, WAL, tamanho de índices, bloat, atraso da limpeza, rejeições por replay e desafios de nonce. Aplicar limites existentes de entrada também aos novos caminhos. Alertar por atraso crescente, saturação e desvio de relógio.

O repositório não fornece um SLO de produção para esses novos fluxos. O aceite de desempenho deve registrar baseline e resultado sob a mesma carga, identificar o ponto de saturação e mostrar recuperação após o pico. O limite de capacidade publicado deve vir dessas medições. Não há evidência para prometer uma latência absoluta nesta etapa.

## 12. Fases e critérios de liberação

| Fase | Prioridade e dependência | Entrega e critério objetivo |
|---|---|---|
| 0. Contratos e qualificação | P0, antes das migrations | Congelar matriz, fixtures, erros de protocolo, versão de toolchain e tags candidatas. Conferir erratas e advisories das versões exatas. Demonstrar assinatura HTTP cruzada, thumbprint comum entre implementações e emissão de assertion com typ obrigatório. Se nenhuma biblioteca HTTP passar, interromper essa fase para decisão. |
| 1. Persistência e chaves | P0, após 0 | Migrations reproduzíveis em banco vazio e sobre schema existente; FKs, RLS, constraints, índices, limpeza e auditoria validados. Interface administrativa cadastra duas chaves de transição e revoga uma. Replay simultâneo tem um único vencedor. |
| 2. Autenticação assimétrica | P0, após 1 | Token, introspecção e revogação autenticam confidenciais pela mesma política. Code, refresh e client credentials funcionam; Basic, credenciais combinadas, audiência incorreta e replay entre endpoints falham. O client público conserva o método aplicável à sua natureza. |
| 3. DPoP no AS e nos três RS | P0, após 1–2 | Emissão e renovação corretas por tipo de client, JWT e opaco, cnf, nonce e proteção contra downgrade. UserInfo, gestão e API Go rejeitam Bearer e proof inválida. O teste de navegador cobre login, refresh e apresentação. |
| 4. HTTP Signatures e M2M | P0, após 1–3 | Toda rota de gestão protegida pelo mesmo mecanismo. Leitura real do api-to-test e escrita controlada funcionam. Cobertura incompleta, substituição de credenciais, corpo modificado, replay e identidade divergente são rejeitados. Retry idempotente não duplica efeitos. |
| 5. Corte integrado | P0, após 2–4 | Atualizar discovery, CORS, OpenAPI, GUI, exemplos e contratos de proxy. Recriar fixtures de desenvolvimento ou invalidar grants legados sem vínculo. Retirar emissão de secrets, caminhos Bearer/Basic e delegações alternativas. Testes verificam a política para clients existentes e recém-criados. |
| 6. Qualificação operacional | P1, antes da liberação | Rodar matriz de regressão, duas réplicas, proxy real, carga, falhas de persistência, fuzzing, race, vet e varreduras. Registrar capacidade, procedimentos de rotação e incidente e evidências dos três RS. Bloquear liberação se qualquer rota obrigatória aceitar downgrade ou se houver vulnerabilidade conhecida não corrigida na dependência adotada. |

Estratégia de corte. Desenvolver as fases em ambiente isolado e publicar o conjunto integrado. Como os dados são de desenvolvimento, é preferível recriar as credenciais, famílias e fixtures a introduzir período de aceitação mista. Para downgrade de versão da aplicação, usar ambiente ou snapshot de desenvolvimento compatível. Não manter um interruptor operacional que volte a aceitar Bearer ou Basic em um realm já submetido à política.

Validações ainda abertas. Permanecem empíricas a escolha da tag final de HTTP Signatures, a interoperabilidade com o SDK de cada consumidor, a compatibilidade concreta do proxy de implantação e a capacidade sustentada do PostgreSQL. Cada item tem teste e consequência de falha definidos acima. A política central, a separação das chaves, os três resource servers do aceite e a obrigatoriedade de assinatura nas leituras e escritas de gestão ficam definidos para aprovação.