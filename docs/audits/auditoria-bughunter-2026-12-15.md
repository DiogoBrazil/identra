# Auditoria de segurança — Identra (revisão de código-fonte, white-box)

> **Acompanhamento de remediação (2026-12-15, pós-`d5a5b5b`):** Nos commits `cecc4c5..98be992`, foram corrigidos ou mitigados **F-02** (recusa da `MASTER_KEY` e segredos de desenvolvimento publicados em `ENV=production`), **F-03** e **F-06** (rate limiting híbrido multi-dimensão com separação volume vs. falhas, `ip_id` + teto distribuído, `RateLimitLease.Refund` e estado global em PostgreSQL 19 para as 10 políticas críticas; ver [ADR-0014](../adr/0014-rate-limiting-hibrido.md)), **F-05** (`TRUSTED_PROXIES` obrigatório no binário em `ENV=production`, salvo `ALLOW_UNPROXIED_PRODUCTION=true`, ver [ADR-0011](../adr/0011-proxy-reverso-e-tls-do-backend.md) e [ADR-0014](../adr/0014-rate-limiting-hibrido.md)) e **F-07** (vínculo da solicitação de autorização ao navegador iniciador via `identra_login_binding` / `migrations/00020_login_binding.sql`, ver [ADR-0008](../adr/0008-claims-tokens-sessoes-e-recuperacao.md) e [ADR-0010](../adr/0010-perfil-de-seguranca-de-clients.md)). Permanecem abertos ou aceitos como risco/design: **F-01**, **F-04**, **F-08**, **F-09**, **F-10** e **F-11**. O corpo abaixo preserva integralmente o relatório original sobre `d5a5b5b`.

- **Data:** 2026-12-15
- **Alvo:** repositório `identra`, branch `adds-increased-security` (HEAD `d5a5b5b`)
- **Método:** revisão estática de código (modo WAPT, grey/white-box) com as skills do Claude-BugHunter (`hunt-oauth`, `triage-validation` e correlatas). Cada achado passou pelo 7-Question Gate e pelo Pre-Severity Gate.
- **Escopo:** autenticação (SSR, OIDC/OAuth, MFA, recuperação e verificação de e-mail), autorização (API admin, API de gerenciamento, service accounts), isolamento multi-tenant (RLS), criptografia, rate limiting, SSRF, upload, infraestrutura de deploy e dependências.
- **Fora do escopo / não realizado:** teste dinâmico contra instância em execução, suíte de integração (precisa de PostgreSQL), `gosec`/`staticcheck` (não instalados), `go test` completo, `npm audit` de `examples/spa-typescript`.

---

## 1. Resumo executivo

**Não foi encontrada nenhuma vulnerabilidade Crítica ou Alta.** Todos os controles de protocolo revisados estão corretos e acima da média de IdPs: PKCE S256 obrigatório, DPoP em todos os tokens, `private_key_jwt` ES256 estrito, RFC 9421 na API de gerenciamento, consumo atômico de tokens e de replay, RLS com `FORCE` em todas as tabelas com `realm_id`, anti-SSRF no dial, imagem distroless não-root.

Os achados são de endurecimento e de configuração. O mais relevante em termos práticos são F-01 (claim de token a partir de atributo editável pelo usuário) e F-02 (o `MASTER_KEY` e a senha de admin de desenvolvimento são aceitos em produção).

| ID | Título | Severidade | Status |
|----|--------|-----------|--------|
| F-01 | Mapeamento de claim aceita atributo editável pelo usuário | Baixa (sobe para Média se o realm usa a claim para autorização) | Confirmado em código + teste |
| F-02 | `MASTER_KEY`/senha de admin de desenvolvimento aceitos em `ENV=production` | Baixa | Confirmado em código + teste |
| F-03 | Bloqueio de login/reset de terceiros pelo limitador por conta | Baixa–Média (CVSS 5.3), decisão de design documentada | Confirmado por teste |
| F-04 | Token CSRF pré-sessão sem assinatura e sem prefixo `__Host-` | Baixa | Confirmado em código |
| F-05 | `TRUSTED_PROXIES` vazio atrás de proxy colapsa o limite por IP | Informativo | Código |
| F-06 | Limitador em memória multiplica o orçamento por réplica | Informativo | Código |
| F-07 | `authRequestID` não vinculado ao navegador iniciador | Informativo | Código |
| F-08 | Chave de tokens com fallback fixo em `provider.go` | Informativo | Código |
| F-09 | Documentação diz HKDF; o código usa `sha256(prefixo‖MasterKey)` | Informativo | Código |
| F-10 | Reuso de authorization code não revoga tokens já emitidos | Informativo | Código |
| F-11 | Squatting de identificador não verificado (ex.: CPF) | Informativo (design) | Código |

Resultados das verificações automatizadas:

| Verificação | Resultado |
|-------------|-----------|
| `go vet ./...` | Passou |
| `govulncheck@v1.10.0 ./...` (Go 1.27.5, a mesma versão do CI) | **No vulnerabilities found** |
| `npm audit --omit=dev` em `web/admin` e `web/docs` | 0 vulnerabilidades |

---

## 2. Achados

### F-01 — Mapeamento de claim aceita atributo editável pelo usuário

- **Severidade:** Baixa. Vira Média se uma aplicação confia na claim para autorização.
- **CVSS 3.1 (cenário de uso para autorização):** `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` = 4.3
- **Local:** `internal/domain/entities/identity/schema.go:497-511` (`ClaimSource`), `internal/application/usecase/client/service.go:530`, `internal/domain/entities/oidc/oidc.go:100-106`

**Descrição.** `ClaimSource` recusa atributos `Sensitive`, mas não considera `EditableByUser`. Um atributo que o próprio usuário pode alterar (`PATCH` do perfil, `identity/service.go:390`) pode ser mapeado para uma claim de token. A proteção que existe é uma denylist de nomes (`schema.go:46-54`, que bloqueia `role` e `roles`), que se contorna com `groups`, `permissions`, `is_admin` e similares.

**Evidência.** Teste descartável (já removido) com um schema contendo `groups` com `EditableByUser: true`:

```
ClaimSource(groups): err=<nil> editable_by_user=true
```

O mesmo teste com `role` falhou em `PrepareAndCompile` ("attribute name is reserved"), o que confirma que a única barreira é o nome. O caminho de emissão (`oidc.go:100`) reutiliza `ClaimSource` sem outra checagem. `SchemaReferenceGuard` (`publish_guard.go`) também só revalida via `ClaimSource`.

**Impacto.** Um usuário final autentica e se autoatribui um valor arbitrário em uma claim assinada pelo IdP (ex.: `groups=admins`). Qualquer aplicação que autorize por essa claim passa a confiar em um valor controlado pelo atacante. Exige que um administrador do realm tenha criado esse mapeamento, por isso a severidade base é Baixa.

**Não demonstrado:** o fluxo completo contra uma instância em execução. Foi provado que a validação aceita a configuração e que o emissor não a barra.

**Correção.** Em `usecase/client/service.go:validateClaimSources` e em `SchemaReferenceGuard`, recusar atributos com `EditableByUser == true` (ou exigir confirmação explícita no mapeamento, ex.: campo `allow_user_editable`). Manter a denylist por nome só como defesa adicional.

---

### F-02 — `MASTER_KEY` e senha de admin de desenvolvimento aceitos em produção

- **Severidade:** Baixa (exige erro de configuração do operador)
- **Local:** `.env.example:33,56`, `compose.yml:84`, `internal/infrastructure/config/config.go`

**Descrição.** O `MASTER_KEY` publicado no repositório (`MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=`, que decodifica para `0123456789abcdef0123456789abcdef`) e a `ADMIN_PASSWORD=AdminIdentra@123` passam na validação de `ENV=production`. Além disso `compose.yml:84` usa `${MASTER_KEY:-<essa chave>}`: se a variável não for definida, a chave pública é usada em silêncio.

**Evidência.** Teste descartável (removido):

```
Load(production, published dev MASTER_KEY): err=<nil> key="0123456789abcdef0123456789abcdef"
```

**Impacto.** A `MASTER_KEY` protege, por envelope AES-GCM, os segredos TOTP, as chaves de assinatura e os tokens cifrados. Quem obtiver um dump do banco ou um backup consegue decifrá-los. A senha de admin conhecida dá controle global se o bootstrap rodar com o `.env.example` copiado.

**Correção.**
1. Em produção, recusar a inicialização se `MASTER_KEY` for igual a uma lista de chaves conhecidas (a do `.env.example` e a usada nos testes) ou tiver baixa entropia.
2. Recusar `ADMIN_PASSWORD` presente em uma denylist de senhas de exemplo quando `ENV=production`.
3. Em `compose.yml`, trocar `:-<chave>` por `:?` ou documentar que o arquivo é só para desenvolvimento. `compose.prod.yml` já está correto (segredos por arquivo).

---

### F-03 — Bloqueio de login e de reset por terceiros (limitador por conta)

- **Severidade:** Baixa–Média. **CVSS 3.1:** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L` = 5.3
- **Local:** `internal/adapters/outbound/ratelimit/ratelimit.go`; admin em `usecase/admin/service.go:121`

**Descrição.** O orçamento por conta (8 tentativas por 5 min sobre o hash do identificador) é consumido por qualquer origem. Os atacantes não precisam da senha para esgotá-lo.

**Evidência.** Teste descartável (removido): 8 tentativas com senha errada de `203.0.113.9` para `victim@example.com`, todas permitidas. A tentativa seguinte, do IP `198.51.100.7` (a vítima, senha correta): `allowed=false`.

**Impacto.** Negação de serviço seletiva contra um usuário, sustentável com 8 requisições a cada 5 min. O bloqueio atinge também o fluxo de recuperação de senha. Atinge o administrador também (`admin:<email>`, 10 por 5 min). O `SECURITY.md` descreve o comportamento como intencional ("sem bloqueios permanentes"), por isso não é uma falha de implementação.

**Correção.** Chavear o orçamento por conta em `(identificador, IP)` mais um teto global por conta bem maior; ou atraso progressivo em vez de recusa; ou CAPTCHA/proof-of-work após N falhas. Para o admin, notificar por e-mail ao atingir o limite.

---

### F-04 — Token CSRF pré-sessão sem assinatura e sem `__Host-`

- **Severidade:** Baixa
- **Local:** `internal/adapters/inbound/http/auth/handler.go` (`verifyFormCSRF`, `ensureCSRFCookie`)

**Descrição.** Sem sessão, o formulário usa double-submit com o cookie `identra_auth_csrf`, sem assinatura e sem prefixo `__Host-` (`Path=/realms/{slug}`). A checagem de `Sec-Fetch-Site` reduz o risco, mas um atacante que controle um subdomínio irmão pode plantar o cookie (cookie tossing) e submeter um formulário com o valor que escolheu.

**Impacto.** Login CSRF ou fixação do cookie de CSRF em navegadores sem `Sec-Fetch-Site`, com pré-requisito de controle de um subdomínio do mesmo registrable domain.

**Correção.** Assinar o token com HMAC (vinculado ao realm e a um nonce) e servir o cookie como `__Host-identra_auth_csrf; Path=/; Secure`. O `Path=/realms/{slug}` impede o prefixo `__Host-`; alternativa é `__Secure-` com HMAC.

---

### F-05 a F-11 — Informativos

- **F-05 — `TRUSTED_PROXIES` vazio atrás de proxy.** `config.go:124` não avisa. Sem a lista, todos os clientes compartilham o IP do proxy e o teto por IP (30 por 5 min) pode bloquear todos. `compose.prod.yml` já exige a variável (`:?`); o risco é para implantações fora do compose. *Correção:* em produção, avisar ou falhar quando vazio e houver `X-Forwarded-*` nas requisições.
- **F-06 — Limitador em memória.** O orçamento é por instância e cresce com o número de réplicas (a topologia de teste já usa 2). Aceitável, mas deve constar na documentação de operação. *Correção:* mover os contadores para o PostgreSQL ou Redis se o limite exato for requisito.
- **F-07 — `authRequestID` não vinculado ao navegador.** `oidc_flow.go` conclui o auth request com qualquer sessão válida apresentada. Está neutralizado por PKCE, `jkt` do DPoP e `state`, então não é explorável hoje. *Correção (defesa em profundidade):* vincular o ID a um cookie definido em `/authorize`.
- **F-08 — Fallback fixo de `TokenEncKey`.** `provider.go:91-93` usa `sha256("identra-dev-ephemeral-token-key")` quando a chave é zero. `bootstrap/app.go` sempre a define, então só é alcançável por mau uso. *Correção:* retornar erro em vez de cair no fallback.
- **F-09 — Documentação x código.** O `SECURITY.md` cita subchaves HKDF, mas `tokenEncKey` e `mfaCookieKey` são `sha256(prefixo‖MasterKey)`. Criptograficamente aceitável (domínios separados); a documentação deve ser alinhada, ou o código migrado para HKDF.
- **F-10 — Reuso de authorization code.** A segunda troca falha, mas não revoga os tokens emitidos na primeira (RFC 6749 §4.1.2 diz SHOULD). *Correção:* revogar a família ligada ao code ao detectar o reuso.
- **F-11 — Squatting de identificador.** Um identificador de login não verificado e único (ex.: CPF) pode ser ocupado por quem se registra primeiro com o próprio e-mail, impedindo o titular legítimo. É consequência da unicidade, não um bypass. *Mitigação:* verificar posse do identificador antes de reservá-lo, ou permitir recuperação administrativa.

---

## 3. Descartados (falsos positivos validados)

| Hipótese | Por que foi descartada |
|----------|------------------------|
| Sequestro de auth request / login CSRF por `authRequestID` | Bloqueado por PKCE + `jkt` do DPoP + `state` (ver F-07, só defesa em profundidade). |
| Mass assignment na edição do próprio perfil | `mergeAttributes` aplica `EditableByUser` em `SelfEdit` (`identity/service.go:390`). |
| IDOR nas rotas admin | Todas passam por `authorizedRealmID` (global ou membership). Criar, desabilitar e excluir realm são só de admin global. |
| Escalada de privilégio pela API de gerenciamento | Service accounts não criam, alteram ou removem service accounts nem a si mesmos; PATCH de realm não altera status. |
| SSRF em back-channel logout e SMTP | Verificação de todos os IPs no dial (privados, loopback, link-local, CGNAT, NAT64), redirects desabilitados. |
| CORS refletindo origem com credenciais | Apenas `allowed_origins` do client, sem credenciais. |
| Injeção de cabeçalho SMTP | `HeaderSafe` e `DotStuffSafe`. |
| Corrida em reset/verificação de e-mail | Consumo atômico (`UPDATE ... RETURNING`), vínculo ao destinatário, TTL, revogação de sessões. |
| Forja do desafio MFA | HMAC com realm, usuário, propósito, expiração e vínculo com a credencial de senha. |
| Oráculo de enumeração/timing em login e reset | `VerifyDummy`; resposta de reset enviada antes do trabalho da conta; mesma resposta para qualquer resultado. |
| SQL injection em `maintenance_repository.go:66` | O `Sprintf` usa `step.table` e `step.where` de `realmSteps`, uma variável de pacote com literais; sem entrada externa. |
| Bomba de descompressão / polyglot no upload de logo | Dimensões validadas por `DecodeConfig` antes do decode; recodificação para PNG remove EXIF e bytes extras; limite de 512 KiB. |
| XSS no exemplo SPA (`innerHTML`) | Todo valor interpolado passa por `escapeHtml`. |
| XSS nas páginas SSR e na SPA admin | CSP `script-src 'none'` nas páginas SSR; nenhum `{@html}` no Svelte; `html/template` sem `template.HTML` em código de produção. |
| Tabelas sem RLS (`realms`, `administrators`, `admin_sessions`) | Plano de controle admin, protegido por autorização de aplicação; sem `realm_id`. |
| Layer-ordering (erro de validação ≠ auth bypass) | Não aplicável: não houve teste remoto. |

---

## 4. Pontos fortes confirmados

- OIDC: PKCE S256 obrigatório; DPoP com nonce de servidor; code armazenado como hash SHA-256 com TTL de 60 s; refresh com rotação e revogação de família; introspecção restrita ao dono ou à audiência.
- Autenticação de client: `private_key_jwt` ES256, sem chaves JSON duplicadas, `typ` e claims exatos, `jti` consumido atomicamente.
- API de gerenciamento: cadeia DPoP → prova com `ath`/`jkt` → assinatura RFC 9421 → permissão avaliada ao vivo.
- Multi-tenant: `ENABLE` + `FORCE ROW LEVEL SECURITY` em 25 tabelas com `realm_id`; papel `identra_app` com `NOBYPASSRLS`; papéis separados de migrator e app.
- Senhas: Argon2id com verificação dummy; operações sensíveis (troca de senha, MFA, exclusão de conta) exigem reprovar a senha.
- Deploy: imagem distroless `nonroot` com digest fixado; `read_only`, `cap_drop: ALL`, `no-new-privileges`; segredos por arquivo em `compose.prod.yml`; actions fixadas por SHA; CI com `govulncheck` (fonte e binário), `go test -race` e suíte de integração com PostgreSQL 19.

---

## 5. Limitações e apêndice de retratações

**Limitações.** Revisão estática: nenhum achado foi exercitado contra uma instância em execução. F-01 foi provado até a validação e a emissão, mas não ponta a ponta; F-02 e F-03 foram provados por testes unitários descartáveis. `go test` completo, `gosec`, `staticcheck` e testes de integração não foram executados. Dependências do exemplo SPA não foram auditadas.

**Retratação: "govulncheck não roda com Go 1.27".**
- *Sinal original:* `govulncheck ./...` falhou duas vezes com "requires go1.27 or later".
- *Evidência que desmente:* `GOTOOLCHAIN=go1.27.5 go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...` (a versão fixada no CI) retornou "No vulnerabilities found".
- *Por que parecia um problema:* o binário local estava compilado com versão antiga do verificador de tipos, e `GOTOOLCHAIN=local` apontava para o Go 1.26.9 instalado.
- *Data:* 2026-12-15.

**Higiene.** Os três testes de prova de conceito foram criados em arquivos temporários e removidos; `git status` mostra apenas os itens não rastreados que já existiam (`.agents/`, `.superpowers/`, `skills-lock.json`) e este relatório. Nada foi commitado.
