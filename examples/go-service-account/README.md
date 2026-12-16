# Conta de serviço em Go: API de gerenciamento do Identra

CLI de exemplo para um backend que administra usuários de um domínio de identidade sem
intervenção humana. Usa apenas a biblioteca padrão.

| Arquivo | Responsabilidade |
|---|---|
| `identra/jose.go` | Chaves P-256, JWK, thumbprint (RFC 7638), assinatura ES256 |
| `identra/proofs.go` | Asserção `private_key_jwt` (`typ client-authentication+jwt`) e provas DPoP |
| `identra/httpsig.go` | Assinatura de mensagens HTTP (RFC 9421) e `Content-Digest` (RFC 9530) |
| `identra/client.go` | `client_credentials` com o desafio `use_dpop_nonce`, cache do token, chamadas assinadas, problemas RFC 9457 e introspecção |
| `main.go` | Comandos `keygen`, `token`, `users list|get|create|update` e `introspect` |

## 1. Gere as chaves

```sh
go run . keygen          # cria secrets/client_auth.pem e secrets/http_signature.pem (0600)
```

O comando imprime as duas **chaves públicas** (JWK). As privadas nunca saem da sua máquina.

## 2. Configure o Identra (console)

1. **Aplicações → Nova aplicação**: preencha **Identificador da aplicação (client_id)** com
   `acme-sync`, **Nome de exibição** (por exemplo, `Acme Sync`, obrigatório), escolha
   **Confidencial (backend)**, marque **Conta de serviço** e as permissões necessárias (por
   exemplo, `identra:users:read` e `identra:users:write`).
2. **Gerenciar credenciais**: registre a primeira JWK com a finalidade **client_auth** e a
   segunda com **http_signature**, usando os `kid` impressos. O cadastro de chaves exige
   administrador global ou administrador do domínio com delegação de credenciais.

## 3. Rode

```sh
cp .env.example .env     # emissor, client_id, caminhos e kids das chaves
go run . token           # obtém um token e mostra as declarações
go run . users list
go run . users create --email ana@example.com --name "Ana Souza" --idempotency-key demo-ana-001
```

## 4. Testes

```sh
go test ./...                                  # offline, contra um Identra simulado
IDENTRA_LIVE=1 go test -run TestLive -v .      # contra o Identra do .env (cria e remove um usuário)
```

## Introspecção

`go run . introspect <token>` consulta `/introspect` autenticando-se com a chave `client_auth`.
O Identra só informa tokens de acesso **de usuário**, e só para a aplicação que os obteve ou
para uma aplicação presente no `aud` do token; nos demais casos (inclusive tokens de conta de
serviço) a resposta é `{"active": false}`.

## Segurança

- As três chaves (client_auth, http_signature e a chave DPoP, gerada em memória) precisam ser
  **diferentes**; o cliente recusa reaproveitamento.
- Guarde as chaves privadas em um cofre de segredos em produção, não em arquivos.
- Para rotacionar, gere uma nova chave, registre-a, troque o `kid` e só então revogue a antiga.
