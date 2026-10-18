# vnas-agent: the always-on AI assistant (runs as its own least-privilege vNAS account).
FROM node:22.11.0-alpine3.20 AS build
WORKDIR /src
COPY package.json package-lock.json ./
COPY packages/core/package.json packages/core/
COPY packages/ai/package.json packages/ai/
COPY apps/web/package.json apps/web/
COPY apps/agent/package.json apps/agent/
RUN npm ci --ignore-scripts
COPY packages packages
COPY apps/agent apps/agent
RUN npm run build -w packages/core -w packages/ai -w apps/agent && npm prune --omit=dev

FROM node:22.11.0-alpine3.20
WORKDIR /app
# node_modules/@vnas/* are workspace symlinks into packages/, so keep the same layout.
COPY --from=build /src/node_modules node_modules
COPY --from=build /src/packages/core/package.json packages/core/package.json
COPY --from=build /src/packages/core/dist packages/core/dist
COPY --from=build /src/packages/ai/package.json packages/ai/package.json
COPY --from=build /src/packages/ai/dist packages/ai/dist
COPY --from=build /src/apps/agent/package.json apps/agent/package.json
COPY --from=build /src/apps/agent/dist apps/agent/dist
ENV AGENT_STATE_DIR=/state AGENT_LISTEN=0.0.0.0:7801 NODE_ENV=production
USER node
VOLUME ["/state"]
EXPOSE 7801
CMD ["node", "apps/agent/dist/main.js"]
