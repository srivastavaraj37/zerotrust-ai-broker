#!/usr/bin/env bash
# CI helper: build the broker image, start the sandbox tool server on the host and the broker container exactly as
# sentinel-sandbox/Dockerfile.broker describes (env vars only, catalogue mounted read-only, MCP on 0.0.0.0:8200).
set -euo pipefail
docker build -t zerotrust-broker .
uv sync --frozen --no-dev
nohup uv run --no-sync sentinel tools > tools.log 2>&1 &
for i in $(seq 1 60); do curl -s -o /dev/null 127.0.0.1:8101 && break; sleep 1; done
mkdir -p audit
docker run -d --name broker --network host \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://127.0.0.1:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://127.0.0.1:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/sentinel-sandbox/src/sentinel_sandbox/catalog:/catalog:ro" \
  -e ZTB_AUDIT_KEY="${ZTB_AUDIT_KEY:-ci-audit-key}" \
  -v "$PWD/audit:/data/audit" \
  zerotrust-broker
for i in $(seq 1 60); do curl -s -o /dev/null 127.0.0.1:8200 && break; sleep 1; done
docker logs broker | head -5
