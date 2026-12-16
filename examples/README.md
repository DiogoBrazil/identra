# Exemplos executáveis do Identra

Projetos pequenos e independentes que acompanham o portal de documentação (`/docs`). Os trechos
de código exibidos no portal são extraídos destes arquivos (marcadores `#region`), então o que
você lê na documentação é o que roda aqui.

| Pasta | O que mostra | Requer |
|---|---|---|
| [`spa-typescript/`](spa-typescript/) | Login de usuário em uma SPA: Authorization Code + PKCE, DPoP com chave não exportável, callback, ID token, `/userinfo`, renovação, chamada à API e logout | Node.js 22+ |
| [`go-resource-server/`](go-resource-server/) | API (servidor de recursos) que valida tokens de acesso DPoP: JWKS, `aud`, `cnf.jkt`, prova DPoP, escopos | Go 1.24+ |
| [`go-service-account/`](go-service-account/) | Backend que usa a API de gerenciamento: `client_credentials` com `private_key_jwt` e DPoP, assinatura HTTP (RFC 9421), idempotência, introspecção | Go 1.24+ |

Os exemplos não fazem parte do binário nem da imagem do Identra e não usam dependências de
runtime além da biblioteca padrão (Go) e das APIs do navegador (SPA).

## Testes

```sh
make examples-test   # testes offline dos três exemplos (não precisam do Identra)
make examples-live   # testes contra um Identra local configurado (ver cada README)
```

Todos os dados dos exemplos (domínio `acme`, `ana@example.com`, chaves) são fictícios. Nunca
versione `.env` nem a pasta `secrets/`: elas já estão no `.gitignore`.
