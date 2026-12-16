# ADR-0013: Portal público de documentação em `/docs`

- **Status:** Aceita
- **Data:** 2026-12-14

## Contexto

A documentação de integração estava espalhada: `docs/INTEGRACAO-OIDC.md`, `docs/TESTE-INTEGRACAO.md`,
as ADRs e os dois OpenAPI. Integrar com o Identra exigia ler o código, e o perfil de segurança
(ADR-0010) é estrito: DPoP obrigatório com nonce, `private_key_jwt`, assinatura RFC 9421 na API de
gerenciamento, sem `client_secret` e sem Bearer. Exemplos genéricos de outros provedores não
funcionam.

## Decisão

1. **Gerador.** Astro Starlight em `web/docs/`, em PT-BR, com a identidade visual do console. A
   saída é estática (`web/docs/dist`), com busca local (Pagefind) e fontes empacotadas. Não há
   requisições externas.
2. **Distribuição.** `web/docs/embed.go` (`package docsweb`) embute o `dist` com `go:embed`, como o
   console. O router registra `/docs` e `/docs/` no host público e no administrativo, protegidos
   pela política `PolicyPublicRead` (`public.read`, [ADR-0014](0014-rate-limiting-hibrido.md)). O
   portal não usa sessão nem cookies e nenhuma rota existente muda.
3. **CSP própria em `/docs`.** O handler substitui a CSP global por uma política do portal:
   - `script-src 'self' 'wasm-unsafe-eval'` mais os hashes SHA-256 dos scripts inline do Starlight;
   - os hashes são gerados no build (`scripts/csp-hashes.mjs` → `dist/_csp/script-hashes.txt`,
     que o handler não serve);
   - `style-src 'unsafe-inline'` para os atributos `style` do realce de código;
   - `form-action 'none'`, `frame-ancestors 'none'`, `connect-src 'self'`.

   Um teste falha se algum script inline do build não tiver hash.
4. **Build.** Estágio `docs-builder` (Node) no `Dockerfile`; alvos `docs-*` no `Makefile`. `build` e
   `test-web` dependem de `docs-build`. Sem `dist`, o binário compila e `/docs/` responde `503`.
5. **Fonte única.**
   - A referência da API de gerenciamento é gerada de `api/management-openapi.yaml` por um
     componente próprio (`ManagementReference.astro`).
   - O plugin `starlight-openapi` foi descartado: os exemplos de requisição que ele gera (Bearer,
     sem assinatura) não funcionam no Identra.
   - Os trechos de código do portal são lidos dos exemplos executáveis por região
     (`Snippet.astro`). Região ou arquivo inexistente quebra o build.
6. **Exemplos executáveis em `examples/`**, fora do módulo principal, do binário e da imagem final
   (só o estágio `docs-builder` os lê):
   - `spa-typescript` (sem bibliotecas de runtime);
   - `go-resource-server` e `go-service-account` (somente stdlib).

   Cada um tem README, `.env.example` e testes offline (`make examples-test`). Os testes contra
   um Identra local ficam em `make examples-live`.
7. **Diagramas** em Mermaid (`src/diagrams/*.mmd`), pré-renderizados em SVG claro e escuro por
   `npm run diagrams` e versionados. O build não precisa de navegador.
8. **Fidelidade.** O portal descreve o comportamento observado. Divergências encontradas ficam em
   `docs/audits/pendencias-documentacao.md`, sem alterar o produto.

## Consequências

- O binário cresce cerca de 4,6 MB (o `dist`, com imagens WebP e fontes em subconjunto latino).
- Toda mudança de contrato precisa atualizar o portal. A referência de gerenciamento e os trechos
  de código acompanham automaticamente; as páginas OIDC são escritas à mão.
- Os exemplos funcionam como testes de regressão de integração: `make examples-live` falha se o
  protocolo mudar.
- O build da imagem passa a exigir Node também para o portal (já exigia para o console).
