FROM node:26.15.0-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f AS build

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
ARG VITE_API_URL=http://localhost:5000
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build

FROM nginx:1.31.10-trixie@sha256:a786635fd3c7b9a57ea089ab1c0713e510f3b548b65fe699ce3d59e4a926b37e

# Base images are pinned by digest, so Debian security fixes published after
# that digest are applied here instead of waiting for the next base refresh.
RUN apt-get -o APT::Update::Error-Mode=any update \
    && apt-get upgrade --yes --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

COPY nginx.conf /etc/nginx/nginx.conf.template
COPY --chmod=0555 docker-entrypoint.sh /usr/local/bin/dashboard-entrypoint
COPY --from=build --chown=nginx:nginx /app/dist /usr/share/nginx/html

USER nginx
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=10s --retries=3 --start-period=20s \
    CMD ["curl", "--fail", "--silent", "--output", "/dev/null", "http://127.0.0.1:3000/"]

# API_URL is the address browsers use to reach the API. It is applied when the
# container starts, so the same image serves every environment.
ENV API_URL=http://localhost:5000

ENTRYPOINT ["/usr/local/bin/dashboard-entrypoint"]
