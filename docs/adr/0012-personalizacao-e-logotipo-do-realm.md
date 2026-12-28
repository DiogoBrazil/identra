# ADR-0012: Personalização da página de login: logotipo e subtítulo do realm

- **Status:** Aceita
- **Data:** 2026-12-14
- **Complementa:** ADR-0003

## Contexto

A página de login de cada realm podia personalizar só o nome e a cor. Abaixo do nome aparecia o
slug, que é um identificador técnico e não um texto para o usuário final.

Já existia um logo "escondido": `theme.logo_mime` e `theme.logo_base64`, dentro do JSONB
`realms.theme`. Esse desenho tinha três problemas:

- até 256 KiB em base64 a cada leitura do realm (toda página de login, toda listagem do painel);
- a validação conferia só os magic bytes, então um arquivo com cabeçalho PNG e qualquer conteúdo
  depois passava;
- não havia upload, remoção nem prévia.

## Decisão

1. **Subtítulo.**
   - Coluna `realms.subtitle` (`TEXT NOT NULL DEFAULT ''`, CHECK de 60 caracteres).
   - `realm.NormalizeSubtitle` remove espaços nas bordas e colapsa os internos. Recusa caracteres
     de controle e de reordenação bidirecional (U+202A–202E, U+2066–2069, U+200E/F, U+061C).
   - O texto é simples, escapado pelo `html/template`. Vazio significa ausente: a página não
     renderiza nenhum elemento abaixo do nome. O slug não aparece mais nas páginas de login, mas
     continua igual em URLs, issuer e vínculos.
   - Editável no painel e na API de gerenciamento (`identra:realm:write`).
2. **Armazenamento do logotipo.**
   - Tabela `realm_logos` (uma linha por realm, `bytea`, `ON DELETE CASCADE`) com RLS fail-closed,
     como as demais tabelas por realm.
   - `realms.logo_sha256` guarda só o digest. A página sabe se há logo e versiona a URL sem ler os
     bytes. O JSON do realm expõe `logo: {sha256} | null`.
   - Substituir faz upsert da única linha, e remover apaga a linha. Nenhum arquivo ou registro fica
     órfão.
   - Não se usa storage externo nem sistema de arquivos: as imagens são pequenas, o banco já é
     replicado e com backup, e várias instâncias passam a servir o mesmo logo sem coordenação.
3. **Higienização** (`outbound.LogoSanitizer`, adapter `adapters/outbound/imaging`).
   - O formato vem só da assinatura do arquivo: PNG, JPEG ou WebP. O Content-Type e o nome do
     arquivo são ignorados. SVG, GIF e outros formatos são recusados (`415`).
   - Arquivo de no máximo 512 KiB (`413`).
   - As dimensões são lidas do cabeçalho **antes** de decodificar os pixels: cada lado entre 32 e
     1024 px (`400`). Isso barra decompression bombs.
   - A imagem é decodificada inteira e **regravada como PNG**, o que descarta EXIF/ICC, chunks de
     texto, bytes após o fim e payloads de arquivos poliglotas. Se o PNG resultante passar de
     1 MiB, o upload é recusado.
   - WebP usa `golang.org/x/image/webp`, mantido pelo time do Go. É a única dependência nova.
4. **Disponibilização.**
   - Público: `GET /realms/{slug}/static/logo?v={sha256}`, só para realm ativo, com:
     - `Content-Type` fixo;
     - `X-Content-Type-Options: nosniff`;
     - `Content-Security-Policy: default-src 'none'; sandbox`;
     - `Cross-Origin-Resource-Policy: cross-origin` *(atualizado de `same-origin` para permitir `<img src>` em aplicações clientes em outros domínios, mantendo `same-origin` no restante da aplicação e `CSP: default-src 'none'; sandbox` + `nosniff` neste endpoint)*;
     - `ETag` igual ao digest, com resposta `304`;
     - `Cache-Control: immutable` quando `v` confere com o digest.
   - A Management API (`GET` e `PATCH /realms/{slug}/api/v1/realm`) também expõe `logo.url` apontando para essa URL versionada.
   - O endpoint não expõe nada além da imagem.
5. **Administração.**
   - `GET|PUT|DELETE /api/v1/admin/realms/{id}/logo` passam por sessão de administrador,
     `authorizedRealmID` (o admin de um realm só altera o próprio realm, e a negação é auditada),
     CSRF em escrita e `If-Match`.
   - Cada escrita incrementa a versão do realm e grava `realm.logo.updated` ou
     `realm.logo.removed`, na mesma transação. `realm.updated` passa a registrar os campos
     alterados em `changed`.
   - A API de gerenciamento **não** altera o logotipo: ele pertence ao realm, e todas as
     aplicações usam o logo do realm vinculado.
   - O painel mostra a prévia do arquivo antes do envio. Para isso, a CSP do painel passou a ter
     `img-src 'self' blob:`.
6. **Migração.**
   - A migration `00017` move os logos legados de `theme` para `realm_logos` antes de ativar o RLS
     e remove as chaves do tema.
   - Realms existentes ficam sem subtítulo e com o logo padrão, quando não tinham logo.
   - O down devolve os logos (≤ 256 KiB) ao tema. Como o migrator não ignora RLS, ele percorre os
     realms com o contexto transacional, como a 00016.

## Consequências

- Os campos `theme.logo_mime` e `theme.logo_base64` foram removidos da API e passam a ser
  recusados (`400`, por causa do decoder estrito). O projeto ainda não tinha versão lançada com
  eles.
- Ler um realm deixou de carregar imagens: listagens e páginas de login ficam mais leves.
- O PNG regravado pode ser maior que um JPEG original. O limite de 1024 px por lado e o teto de
  1 MiB mantêm o tamanho previsível.
