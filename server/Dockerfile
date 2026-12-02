FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY admin/ ./admin/
RUN npm run build

FROM node:24-bookworm-slim
WORKDIR /app
RUN install -d -o node -g node -m 0700 /data
COPY --from=build /app/admin/dist/ ./admin/dist/
COPY relay.mjs ./
USER node
ENV RELAY_LISTEN=0.0.0.0 RELAY_PORT=8080 RELAY_DATABASE=/data/relay.sqlite
EXPOSE 8080
CMD ["node", "relay.mjs"]
