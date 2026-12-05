# determinity gateway v2 as a container: no root systemd on the host, credentials in a root-owned Docker volume
# that only the gateway's uid can read. Build from the repository root (the image needs lib/audit.py):
#
#   docker build -f layer/gateway/Dockerfile -t determinity-gateway:local .
#   docker build -f layer/gateway/Dockerfile -t determinity-gateway:local \
#     --build-arg KUBECTL_URL=https://dl.k8s.io/release/v1.31.4/bin/linux/amd64/kubectl \
#     --build-arg KUBECTL_SHA256=<sha256 from the release page> .
#
# Pin PYTHON_IMAGE by digest for production (python:3.12-slim@sha256:...).
ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}

# Optional CLI for exec actions, verified by sha256 before it is installed. No curl in the image: Python fetches it.
ARG KUBECTL_URL=""
ARG KUBECTL_SHA256=""
RUN set -eu; \
    if [ -n "$KUBECTL_URL" ]; then \
      [ -n "$KUBECTL_SHA256" ] || { echo "KUBECTL_SHA256 is required with KUBECTL_URL" >&2; exit 1; }; \
      python3 -I -c 'import hashlib,sys,urllib.request; d=urllib.request.urlopen(sys.argv[1],timeout=120).read(); h=hashlib.sha256(d).hexdigest(); sys.exit("sha256 mismatch: "+h) if h!=sys.argv[2] else open("/usr/local/bin/kubectl","wb").write(d)' "$KUBECTL_URL" "$KUBECTL_SHA256"; \
      chmod 0755 /usr/local/bin/kubectl; \
    fi; \
    groupadd --system --gid 10001 gateway; \
    useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin gateway; \
    install -d -m 0755 /opt/determinity/gateway /opt/determinity/lib /etc/determinity/gateway; \
    install -d -m 0700 -o 10001 -g 10001 /var/lib/determinity/gateway /run/determinity-creds

COPY layer/gateway/gateway.py layer/gateway/gw_exec.py layer/gateway/gw_filters.py layer/gateway/gw_kubectl.py layer/gateway/gw_predicates.py \
     layer/gateway/gw_schema.py layer/gateway/gw_sql.py layer/gateway/actions.schema.json layer/gateway/acl.schema.json \
     /opt/determinity/gateway/
COPY lib/audit.py /opt/determinity/lib/audit.py

ENV DETERMINITY_LIB=/opt/determinity/lib \
    GATEWAY_BIND=0.0.0.0 \
    GATEWAY_PORT=8780 \
    GATEWAY_CREDS=/run/determinity-creds \
    GATEWAY_STRICT_CREDS=1 \
    GATEWAY_AUDIT=/var/lib/determinity/gateway/audit.jsonl \
    GATEWAY_DISABLE=/var/lib/determinity/gateway/gateway.disable \
    PYTHONDONTWRITEBYTECODE=1

USER 10001:10001
EXPOSE 8780
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python3", "-I", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8780/healthz', timeout=3)"]
ENTRYPOINT ["python3", "-I", "/opt/determinity/gateway/gateway.py"]
