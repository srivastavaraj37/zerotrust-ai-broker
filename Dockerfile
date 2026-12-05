# ZeroTrust AI Broker — judging container (broker contract section 8).
#
#   docker build -t zerotrust-broker .
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -e ZTB_AUDIT_KEY=<any secret, enables keyed (MAC) verification of the audit log> \
#     -v <host audit dir>:/data/audit \
#     zerotrust-broker
#
# Serves MCP on 0.0.0.0:8200/mcp. Needs no internet at run time (no model weights: detection is local and
# deterministic). The audit log is written to /data/audit/audit.jsonl (+ audit.jsonl.head, the anchored chain head).
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_NO_CACHE=1
COPY pyproject.toml uv.lock README.md ./
COPY sentinel-sandbox ./sentinel-sandbox
COPY ztbroker ./ztbroker
COPY policies ./policies
RUN uv sync --frozen --no-dev && mkdir -p /data/audit /var/lib/ztb

ENV SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    ZTB_POLICY_DIR=/app/policies \
    ZTB_AUDIT_LOG=/data/audit/audit.jsonl \
    ZTB_STATE_DIR=/var/lib/ztb \
    ZTB_AUDIT_KEY_FILE=/var/lib/ztb/audit.key
EXPOSE 8200
VOLUME ["/data/audit"]
CMD ["sh", "-c", "exec uv run --no-sync sentinel broker --module ztbroker.broker"]
