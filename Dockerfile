# SPDX-FileCopyrightText: 2026 Cacophony contributors
#
# SPDX-License-Identifier: MPL-2.0
#
# Build:  docker build -t cacophony .
# Run:    docker run -p 8477:8477 -v cacophony-data:/app/data cacophony
#
# The container binds 0.0.0.0 (CACOPHONY_HOST) so that -p port mapping
# actually reaches the server. Set CACOPHONY_DOMAIN / CACOPHONY_PUBLIC_BASE_URL
# / CACOPHONY_ADMIN_PASSWORD at runtime for a real deployment.

FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci --include=dev || npm install
COPY tsconfig.json ./
COPY src ./src
COPY scripts ./scripts
RUN npm run build

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production
ENV CACOPHONY_HOST=0.0.0.0
COPY package.json package-lock.json* ./
RUN (npm ci --omit=dev || npm install --omit=dev) && npm cache clean --force
COPY --from=build /app/dist ./dist
EXPOSE 8477
VOLUME ["/app/data"]
ENTRYPOINT ["node", "dist/src/index.js"]
