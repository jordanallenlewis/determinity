# determinity model gateway as a container: the AWS credential lives in a root-owned Docker volume that only the
# gateway's uid can read; agents never mount it. Build from the repository root (the image needs lib/audit.py):
#
#   docker build -f layer/model-gateway/Dockerfile -t determinity-model-gateway:local .
#
# Pin PYTHON_IMAGE by digest for production (python:3.12-slim@sha256:...).
ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}

RUN set -eu; \
    groupadd --system --gid 10001 gateway; \
    useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin gateway; \
    install -d -m 0755 /opt/determinity/model-gateway /opt/determinity/lib /etc/determinity/model-gateway; \
    install -d -m 0700 -o 10001 -g 10001 /var/lib/determinity/model-gateway /run/determinity-creds

COPY layer/model-gateway/model_gateway.py layer/model-gateway/mg_sigv4.py layer/model-gateway/mg_eventstream.py \
     /opt/determinity/model-gateway/
COPY lib/audit.py /opt/determinity/lib/audit.py

ENV DETERMINITY_LIB=/opt/determinity/lib \
    MODEL_GATEWAY_BIND=0.0.0.0 \
    MODEL_GATEWAY_PORT=8791 \
    MODEL_GATEWAY_CREDS=/run/determinity-creds \
    MODEL_GATEWAY_STRICT_CREDS=1 \
    MODEL_GATEWAY_STATE=/var/lib/determinity/model-gateway/usage.json \
    MODEL_GATEWAY_AUDIT=/var/lib/determinity/model-gateway/audit.jsonl \
    MODEL_GATEWAY_DISABLE=/var/lib/determinity/model-gateway/model-gateway.disable \
    PYTHONDONTWRITEBYTECODE=1

USER 10001:10001
EXPOSE 8791
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python3", "-I", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8791/healthz', timeout=3)"]
ENTRYPOINT ["python3", "-I", "/opt/determinity/model-gateway/model_gateway.py"]
