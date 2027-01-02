# syntax=docker/dockerfile:1.7
# Multi-stage hardened Next.js standalone build for kairem-web (ADR-010 S6 target).

FROM node:22.23.3-alpine AS deps

WORKDIR /app

COPY frontend/package.json frontend/package-lock.json ./

RUN npm ci --ignore-scripts

FROM node:22.23.3-alpine AS builder

WORKDIR /app

ARG NEXT_PUBLIC_API_BASE_URL=https://api.kairem.com
ENV NEXT_TELEMETRY_DISABLED=1 \
    NEXT_PUBLIC_API_BASE_URL=${NEXT_PUBLIC_API_BASE_URL}

COPY --from=deps /app/node_modules ./node_modules
COPY frontend/ ./
RUN mkdir -p /app/public

RUN npm run build

FROM node:22.23.3-alpine AS runner

WORKDIR /app

ENV NODE_ENV=production \
    PORT=3000 \
    HOSTNAME=0.0.0.0 \
    NEXT_TELEMETRY_DISABLED=1

RUN addgroup -g 10001 -S kairem \
    && adduser -u 10001 -S kairem -G kairem \
    && mkdir -p /app/.next \
    && chown -R 10001:10001 /app

COPY --from=builder --chown=10001:10001 /app/public ./public
COPY --from=builder --chown=10001:10001 /app/.next/standalone ./
COPY --from=builder --chown=10001:10001 /app/.next/static ./.next/static

EXPOSE 3000

USER 10001:10001

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

CMD ["node", "server.js"]
