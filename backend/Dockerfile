FROM node:20-bookworm-slim AS zkp_runtime

WORKDIR /opt/snarkjs
RUN npm init -y >/dev/null 2>&1 && npm install --no-audit --no-fund snarkjs@^0.7.6

FROM python:3.11-slim-bookworm AS runtime

ARG INSTALL_AI=false

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/backend \
    PORT=8000

WORKDIR /app

COPY --from=node:20-bookworm-slim /usr/local/bin/node /usr/local/bin/node
COPY --from=zkp_runtime /opt/snarkjs/node_modules /app/node_modules

COPY backend/requirements.txt backend/requirements-ai.txt /app/backend/
RUN python -m pip install --no-cache-dir --upgrade pip && \
    python -m pip install --no-cache-dir -r /app/backend/requirements.txt && \
    if [ "$INSTALL_AI" = "true" ]; then python -m pip install --no-cache-dir -r /app/backend/requirements-ai.txt; fi

COPY backend /app/backend
COPY zkp/build/verification_key.json /app/zkp/build/verification_key.json
COPY zkp/build/merkle_tree.json /app/zkp/build/merkle_tree.json
COPY zkp/build/eta_public_key.b64 /app/zkp/build/eta_public_key.b64

RUN groupadd --system medchain && \
    useradd --system --gid medchain --create-home medchain && \
    mkdir -p /app/data/ipfs_storage && \
    chown -R medchain:medchain /app

USER medchain

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
