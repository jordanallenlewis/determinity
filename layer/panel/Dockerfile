# determinity-panel: the data side of Determinity's page in Trinity. Build from the repository root (the image
# needs lib/audit.py):
#
#   docker build -f layer/panel/Dockerfile -t determinity-panel:local .
#
# Pin PYTHON_IMAGE by digest for production (python:3.12-slim@sha256:...).
ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}

RUN set -eu; \
    groupadd --system --gid 10003 panel; \
    useradd --system --uid 10003 --gid 10003 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin panel; \
    install -d -m 0755 /opt/determinity/panel /opt/determinity/lib; \
    install -d -m 0700 -o 10003 -g 10003 /state

COPY layer/panel/determinity_panel.py /opt/determinity/panel/determinity_panel.py
COPY lib/audit.py /opt/determinity/lib/audit.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    DP_PORT=8790

USER 10003:10003
EXPOSE 8790
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python3", "-I", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8790/healthz', timeout=3)"]
ENTRYPOINT ["python3", "-I", "/opt/determinity/panel/determinity_panel.py"]
