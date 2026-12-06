# syntax=docker/dockerfile:1.10

# Stage 1: Frontend build (ready for web/admin SPA in Phase 7)
FROM node:24-alpine AS frontend-builder
WORKDIR /src/web/admin
# Copy and build SPA when web/admin/package.json is present
COPY . /tmp/repo/
RUN if [ -f /tmp/repo/web/admin/package.json ]; then \
      cp -r /tmp/repo/web/admin/. . && npm ci && npm run build; \
    else \
      mkdir -p dist && touch dist/.gitkeep; \
    fi

# Stage 2: Go binary build
FROM golang:1.27-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=frontend-builder /src/web/admin/dist ./web/admin/dist
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/identra ./cmd/identra

# Stage 3: Minimal distroless runtime
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /
COPY --from=go-builder /out/identra /identra
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/identra"]
CMD ["serve"]
