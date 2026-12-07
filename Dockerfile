# syntax=docker/dockerfile:1.7
# vNAS server image: static Go binary + built web client on distroless (no shell, no package manager).

FROM node:22.23.3-alpine3.23 AS web
WORKDIR /src
COPY package.json package-lock.json ./
COPY packages/core/package.json packages/core/
COPY packages/ai/package.json packages/ai/
COPY apps/web/package.json apps/web/
COPY apps/agent/package.json apps/agent/
RUN npm ci --ignore-scripts
COPY packages/core packages/core
COPY apps/web apps/web
RUN npm run build -w packages/core && npm run build -w apps/web

FROM golang:1.27.4-alpine3.23 AS server
WORKDIR /src
COPY server/go.mod server/go.sum ./
RUN go mod download && go mod verify
COPY server/ ./
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/vnasd ./cmd/vnasd
# Distroless has no shell to mkdir/chown at runtime. Ship /data owned by nonroot
# with mode 0700: Docker seeds new named/anonymous volumes from the image path,
# so a fresh `docker compose up` gets a writable, private data directory.
RUN mkdir -m 0700 -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=server /out/vnasd /usr/local/bin/vnasd
COPY --from=web /src/apps/web/dist /app/web
COPY --from=server --chown=65532:65532 --chmod=0700 /out/data /data
ENV VNAS_ADDR=:8080 VNAS_DATA_DIR=/data VNAS_WEB_DIR=/app/web
VOLUME ["/data"]
EXPOSE 8080
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/usr/local/bin/vnasd", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/vnasd"]
CMD ["serve"]
