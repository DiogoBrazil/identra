# SPA TypeScript integrada ao Identra

Aplicação de página única, sem framework, que faz o login do usuário no Identra e chama uma API
protegida. Todo o protocolo está em `src/oidc/` (sem bibliotecas de runtime):

| Arquivo | Responsabilidade |
|---|---|
| `src/config.ts` | Lê a configuração pública (`VITE_*`) |
| `src/oidc/pkce.ts` | PKCE S256 |
| `src/oidc/dpop.ts` | Chave DPoP P-256 **não exportável** em IndexedDB, thumbprint (RFC 7638) e provas DPoP |
| `src/oidc/client.ts` | Discovery, login (`/authorize` com `dpop_jkt`), callback, troca do code com o desafio `use_dpop_nonce`, verificação do ID token, sessão (limpa automaticamente sessões expiradas sem refresh token), renovação, `/userinfo` (renova uma vez em `401`) e logout |
| `src/api.ts` | `apiFetch`: chamada à sua API com `Authorization: DPoP` e prova com `ath`, renovação em 401 |
| `src/main.ts` | Roteamento (`/callback` e tela inicial), renderização do perfil e retorno ao login em `login_required` |

## 1. Configure o Identra (console)

1. No domínio de identidade, em **Aplicações → Nova aplicação**:

   - **Identificador da aplicação (client_id):** `acme-web`
   - **Nome de exibição:** `Acme Web` (obrigatório)
   - **Tipo de aplicação:** Pública (SPA ou aplicativo móvel)
   - **URIs de redirecionamento (uma por linha):** `https://localhost:5173/callback`
   - **Escopos permitidos:** `openid profile email offline_access orders:read`

2. Depois de cadastrar, abra **Editar aplicação** na aplicação criada e preencha:

   - **Redirecionamento após sair (logout):** `https://localhost:5173/`
   - **Origens permitidas (CORS):** `https://localhost:5173`
   - **Audiências adicionais:** `acme-api` (o identificador da API de exemplo)

O Identra só redireciona para URIs HTTPS, inclusive em `localhost`; por isso o servidor de
desenvolvimento usa TLS com certificado autoassinado (`@vitejs/plugin-basic-ssl`). Aceite o
certificado uma vez no navegador ou use um certificado confiável local (por exemplo, mkcert).

## 2. Configure e rode

```sh
cp .env.example .env     # ajuste o emissor (issuer) do seu domínio
npm install
npm run dev              # https://localhost:5173
```

Para a chamada à API funcionar, rode também o [servidor de recursos](../go-resource-server/).

## 3. Testes

```sh
npm test                 # unitários offline (Vitest): PKCE, provas DPoP, verificação do ID token
npm run check            # verificação de tipos

# Ponta a ponta contra um Identra real: login, consentimento, API, renovação e logout.
# Inicia a SPA e a API de exemplo; use um usuário de teste do domínio.
npx playwright install --only-shell chromium   # uma vez
E2E_EMAIL=ana@example.com E2E_PASSWORD='...' npm run e2e
```

## Decisões de segurança

- **Chave DPoP não exportável.** O par de chaves é criado com `extractable: false` e guardado no
  IndexedDB: um script injetado pode usá-lo enquanto a página está aberta, mas não consegue
  copiá-lo. Os tokens só funcionam com essa chave (`cnf.jkt`).
- **Tokens em `sessionStorage`.** Escolha didática para sobreviver ao recarregamento da página.
  Como os tokens são vinculados à chave DPoP, copiá-los não basta para usá-los em outro lugar.
  Para o maior isolamento, mantenha-os só em memória (o usuário entra de novo ao recarregar) ou
  use um backend-for-frontend.
- **Nenhum segredo no frontend.** Tudo em `.env` é público e vai para o bundle (`VITE_*`).
- **Refresh token rotativo.** Cada renovação devolve um refresh token novo; reusar o antigo
  encerra toda a família de tokens (`invalid_grant`).
