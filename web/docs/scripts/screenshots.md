# Screenshots do portal

As imagens de `src/assets/screens/*.png` são capturas reais do console e das páginas de login de um
Identra local. O componente `Shot.astro` as converte para WebP no build; um nome inexistente
quebra o build.

## Regras

- **Somente dados fictícios.** Domínio `acme` ("Acme Corp", subtítulo "Portal do cliente"),
  aplicações `acme-web`, `acme-api` e `acme-sync`, usuário `bruno@example.com` ("Bruno Lima").
- **Nada real na tela:** nem o e-mail do administrador (o campo mostra `admin@acme.example`), nem
  senhas, outros domínios, tokens válidos ou chaves privadas. Tokens expirados e identificadores
  aleatórios de teste podem aparecer.
- Janela de 1280 × 860 px (seções do console podem ser recortadas no elemento), tema claro,
  idioma pt-BR, PNG sem compressão extra.
- Depois de capturar, revise cada imagem antes do commit.

## Como recapturar

1. `make up` e entre no console como administrador. O Mailpit da stack de desenvolvimento
   (`http://127.0.0.1:8027`) recebe os e-mails de cadastro.
2. Recrie o cenário do [início rápido](../src/content/docs/comecando/inicio-rapido.mdx): domínio
   `acme`, atributos publicados, aplicação `acme-web` com
   `https://localhost:5173/callback`, conta de serviço `acme-sync` e a API `acme-api`.
3. Rode os exemplos (`examples/spa-typescript`, `examples/go-resource-server`) para as telas da
   SPA.
4. Capture com o Playwright (por exemplo, `page.screenshot({ path })` ou
   `locator.screenshot()` para uma seção) e salve com o mesmo nome em `src/assets/screens/`.
5. `npm run build` e confira a página no portal.

## Onde cada imagem é usada

| Arquivo | Páginas |
|---|---|
| `auth-consent.png` | comecando/inicio-rapido.mdx, integracao/frontend/login.mdx |
| `auth-login.png` | integracao/frontend/login.mdx |
| `auth-register.png` | integracao/frontend/login.mdx |
| `auth-register-sent.png` | integracao/frontend/login.mdx |
| `auth-verify-email.png` | integracao/frontend/login.mdx |
| `client-create-public.png` | comecando/inicio-rapido.mdx |
| `client-create-service-account.png` | integracao/backend/conta-de-servico.mdx |
| `client-edit-claims.png` | integracao/frontend/tokens.mdx |
| `client-edit-scopes.png` | comecando/inicio-rapido.mdx |
| `client-edit-tokens.png` | comecando/inicio-rapido.mdx |
| `client-edit-urls.png` | comecando/inicio-rapido.mdx |
| `client-integration-endpoints.png` | comecando/inicio-rapido.mdx, configuracao/index.mdx |
| `client-keys-list.png` | integracao/backend/credenciais.mdx |
| `client-keys-register.png` | integracao/backend/conta-de-servico.mdx |
| `console-login.png` | comecando/inicio-rapido.mdx |
| `realm-create.png` | comecando/inicio-rapido.mdx |
| `realm-edit-auth.png` | comecando/inicio-rapido.mdx |
| `realm-edit-claims.png` | comecando/inicio-rapido.mdx |
| `schema-draft.png` | comecando/inicio-rapido.mdx |
| `schema-publish.png` | comecando/inicio-rapido.mdx |
| `spa-api-call.png` | integracao/frontend/chamando-apis.mdx |
| `spa-signed-in.png` | comecando/inicio-rapido.mdx |
