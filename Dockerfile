# SPDX-FileCopyrightText: 2026 Cacophony contributors
# SPDX-License-Identifier: MPL-2.0
#
# Build:  docker build -t cacophony .
# Run:    docker run -p 8477:8477 -v cacophony-data:/app/data cacophony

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
COPY package.json package-lock.json* ./
RUN (npm ci --omit=dev || npm install --omit=dev) && npm cache clean --force
COPY --from=build /app/dist ./dist
EXPOSE 8477
VOLUME ["/app/data"]
ENTRYPOINT ["node", "dist/src/index.js"]
