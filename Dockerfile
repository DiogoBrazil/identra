# syntax=docker/dockerfile:1.10@sha256:865e5dd094beca432e8c0a1d5e1c465db5f998dca4e439981029b3b81fb39ed5

FROM node:24.20.0-alpine@sha256:e67514e5d0f6c46656005e1b693b2ec9d52e80b641307de684d4a015ba7a4eaf AS frontend-builder
WORKDIR /src/web/admin
COPY web/admin/package.json web/admin/package-lock.json ./
RUN npm ci
COPY web/admin/index.html web/admin/svelte.config.js web/admin/tsconfig.json web/admin/vite.config.ts ./
COPY web/admin/src ./src
RUN npm run build

FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS go-builder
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
