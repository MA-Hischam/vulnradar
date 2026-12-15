# Build context is the repository root (see docker-compose.yml) so the web client can be built here.
FROM node:22-alpine AS web
WORKDIR /web
COPY web/package*.json ./
RUN npm install
COPY web ./
RUN npm run build

FROM node:22-alpine
WORKDIR /app
COPY gateway/package*.json ./
RUN npm install --omit=dev
COPY gateway/src ./src
COPY --from=web /web/dist ./public
ENV WEB_DIST=/app/public
EXPOSE 8080
CMD ["node", "src/server.js"]
