FROM node:20-alpine AS build

WORKDIR /app
ARG VITE_API_BASE_URL=http://localhost:8000
ARG VITE_ENABLE_DEMO_LOGIN=false
ARG VITE_ALLOW_DEMO_ETA_KEY=false
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL \
    VITE_ENABLE_DEMO_LOGIN=$VITE_ENABLE_DEMO_LOGIN \
    VITE_ALLOW_DEMO_ETA_KEY=$VITE_ALLOW_DEMO_ETA_KEY

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/ ./
RUN npm run build

FROM nginx:1.27-alpine AS runtime

# ARGs are scoped per build stage; re-declare so the CSP sed below sees the value.
ARG VITE_API_BASE_URL=http://localhost:8000

COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf
RUN sed -i "s|http://localhost:8000 http://127.0.0.1:8000|${VITE_API_BASE_URL}|g" /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:80/robots.txt || exit 1

CMD ["nginx", "-g", "daemon off;"]
