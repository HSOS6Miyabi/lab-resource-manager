FROM node:22-bookworm-slim
WORKDIR /opt/fixture
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY server.cjs ./
USER node
EXPOSE 9000
CMD ["node","server.cjs"]
