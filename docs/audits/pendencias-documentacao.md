# Pendências encontradas ao escrever o portal de documentação

- **Data:** 2026-12-14
- **Origem:** escrita e validação do portal `/docs` ([ADR-0013](../adr/0013-portal-de-documentacao.md)), com
  os exemplos de `examples/` executados contra um Identra local.
- **Tratamento:** os itens 3 e 7 foram corrigidos em 2026-12-14 (ver cada item). Os demais seguem
  para avaliação, e o portal descreve o comportamento atual.

1. telemetry.ClassifyRoute (internal/infrastructure/telemetry/metrics.go) classifica os endpoints OIDC como /realms/*/oauth/<endpoint>, mas os endpoints reais são /realms/{slug}/<endpoint> (authorize, token, userinfo, introspect, revoke, logout, jwks). As requisições ao protocolo caem todas no rótulo genérico /realms/*, e o teste de métricas usa o caminho inexistente /realms/x/oauth/token.
2. URIs de redirecionamento HTTP em loopback: o console ("Em desenvolvimento local, permite HTTP em localhost ou 127.0.0.1") e cliententity.ValidateRedirectURI aceitam cadastrar http://localhost/..., mas o /authorize recusa ("This client's redirect_uri is http and is not allowed"), porque o ClientAdapter (internal/adapters/outbound/postgres/oidc_repository.go) mapeia aplicações públicas para ApplicationTypeUserAgent e confidenciais para ApplicationTypeWeb, com DevMode() sempre false; o zitadel só aceita http nesses tipos com DevMode. Na prática, toda aplicação precisa de HTTPS, inclusive em localhost. A documentação orienta HTTPS local (certificado de desenvolvimento).
3. `email_verified` em /userinfo: usuário de autocadastro que confirmou o e-mail pelo link (email_verified_at preenchido; o console mostra verificado) recebe "email_verified": false em /userinfo (domínio acme, recovery_email_attribute=email, mapeamento email→email). A regra está em internal/domain/entities/oidc/oidc.go:87 (sub.EmailVerified && attr.Name == Realm.RecoveryEmailAttribute) e o valor é lido em loadClaimSubject (oidc_repository.go). Observado ao vivo em 2026-12-14. **Corrigido:** a causa era SetUserinfoFromToken (oidc_repository.go), que não lia users.email_verified_at e deixava ClaimSubject.EmailVerified sempre false; o caminho do ID token (loadClaimSubject) já lia. Teste: tests/integration/userinfo_scopes_test.go.
4. Declarações padrão (name, email) não aparecem no ID token por padrão: só em /userinfo, a menos que a aplicação ative standard_claims_in_id_token. Comportamento coerente com o código; documentado (não é defeito).
5. Introspecção só resolve tokens de acesso de USUÁRIO (resolveUserAccessToken; o sub precisa ser UUID). Tokens client_credentials de contas de serviço respondem {"active":false}, inclusive para a própria conta. Coerente com o código; documentado como limitação.
6. Aplicação confidencial sem conta de serviço exige ao menos uma URI de redirecionamento, mesmo quando só será usada para introspecção (servidor de recursos com tokens opacos). Na documentação, orienta-se cadastrar uma URI HTTPS não utilizada. Avaliar se o caso "somente introspecção" merece tratamento próprio.
7. Escopos padrão do OpenID Connect fora de "Escopos permitidos": no /authorize, a validação do zitadel (ValidateAuthReqScopes) mantém openid, profile, email, phone, address e offline_access mesmo que não estejam nos escopos permitidos da aplicação; o ClientAdapter.IsScopeAllowed só é consultado para escopos não padrão. Observado: acme-web (sem phone nos escopos permitidos) recebeu a tela de consentimento listando "phone". Escopos desconhecidos (ex.: admin) são descartados em silêncio, sem invalid_scope. O escopo era gravado em auth_requests e concedido, então BuildClaims liberava phone_number. **Corrigido:** OIDCRepository.CreateAuthRequest grava só Client.FilterRequestedScopes(req.Scopes), que descarta em silêncio os escopos fora dos permitidos (openid sempre fica; offline_access exige refresh token habilitado). Teste: tests/integration/userinfo_scopes_test.go.
8. Preflight CORS: com Access-Control-Request-Headers fora de ordem ("dpop,content-type"), o Identra responde 204 sem cabeçalhos CORS; em ordem ("content-type,dpop", como os navegadores enviam) funciona. Sem impacto para navegadores; registrado para avaliação.

## Como o portal trata cada item

| Item | No portal |
|---|---|
| 1 | Não afeta a integração; não citado |
| 2 | Orienta HTTPS também em `localhost` e explica o erro em "Solução de problemas" |
| 3 | Corrigido; `/userinfo` documenta o significado de `email_verified` |
| 4 | Documentado como comportamento: declarações padrão em `/userinfo` ou com a opção do ID token |
| 5 | Documentado como limitação na referência de `/introspect` |
| 6 | Orienta cadastrar uma URI HTTPS não utilizada |
| 7 | Corrigido; referência de `/authorize` descreve o descarte dos escopos não permitidos |
| 8 | Não afeta navegadores; não citado |
