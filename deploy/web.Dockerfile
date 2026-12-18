FROM node:22-bookworm-slim AS build
WORKDIR /src
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build
FROM nginxinc/nginx-unprivileged:1.28-alpine
USER root
RUN apk add --no-cache jq
COPY --chmod=0755 deploy/render-ingress.sh /usr/local/bin/lab-render-ingress
COPY --chmod=0755 deploy/web-entrypoint.sh /usr/local/bin/lab-web-entrypoint
COPY --from=build /src/dist/ /usr/share/nginx/html/
EXPOSE 8080
USER 101:101
ENTRYPOINT ["/usr/local/bin/lab-web-entrypoint"]
