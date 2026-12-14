# syntax=docker/dockerfile:1.10@sha256:865e5dd094beca432e8c0a1d5e1c465db5f998dca4e439981029b3b81fb39ed5

FROM node:24.20.0-alpine@sha256:e67514e5d0f6c46656005e1b693b2ec9d52e80b641307de684d4a015ba7a4eaf AS frontend-builder
WORKDIR /src/web/admin
COPY web/admin/package.json web/admin/package-lock.json ./
RUN npm ci
COPY web/admin/index.html web/admin/svelte.config.js web/admin/tsconfig.json web/admin/vite.config.ts ./
COPY web/admin/src ./src
RUN npm run build

# The developer portal (/docs). examples/ is copied only into this stage: the pages quote its
# files at build time, and none of it reaches the Go builder or the final image.
FROM node:24.20.0-alpine@sha256:e67514e5d0f6c46656005e1b693b2ec9d52e80b641307de684d4a015ba7a4eaf AS docs-builder
WORKDIR /src/web/docs
COPY web/docs/package.json web/docs/package-lock.json ./
RUN npm ci
COPY api/management-openapi.yaml /src/api/management-openapi.yaml
COPY examples /src/examples
COPY web/docs/astro.config.mjs web/docs/tsconfig.json ./
COPY web/docs/public ./public
COPY web/docs/scripts ./scripts
COPY web/docs/src ./src
RUN npm run build

FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS go-builder
WORKDIR /src
ENV GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
COPY web/auth ./web/auth
COPY web/admin/embed.go ./web/admin/embed.go
COPY --from=frontend-builder /src/web/admin/dist ./web/admin/dist
COPY web/docs/embed.go ./web/docs/embed.go
COPY --from=docs-builder /src/web/docs/dist ./web/docs/dist
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/identra ./cmd/identra

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
WORKDIR /
COPY --from=go-builder /out/identra /identra
# The image runs as production unless the deployment says otherwise: Secure cookies and the
# production configuration checks are on by default (compose.yml sets ENV=development for local use).
ENV ENV=production
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/identra"]
CMD ["serve"]
