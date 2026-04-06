# Stage 1: Build the React application
FROM node:20-slim AS build

WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci
COPY . .
ARG REACT_APP_API_URL=http://localhost:5000
ENV REACT_APP_API_URL=$REACT_APP_API_URL
RUN npm run build

# Stage 2: Serve the built static files
FROM node:20-slim

RUN npm install -g serve

# Create non-root user
RUN useradd --no-create-home --shell /bin/false appuser

WORKDIR /app
COPY --from=build /app/build ./build
RUN chown -R appuser:appuser /app

USER appuser

EXPOSE 3000

# Node.js-based health check (no curl/wget needed)
HEALTHCHECK --interval=30s --timeout=10s --retries=3 --start-period=20s \
    CMD node -e "require('http').get('http://localhost:3000', (r) => process.exit(r.statusCode < 500 ? 0 : 1)).on('error', () => process.exit(1))"

CMD ["serve", "-s", "build", "-l", "3000"]
