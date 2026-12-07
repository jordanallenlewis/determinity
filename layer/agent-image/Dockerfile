# Determinity hardened agent image: an overlay on Trinity's own agent base image.
#
# Trinity's image is not modified. This file starts FROM it and:
#   - removes sudo (package, sudoers file, sudo group membership) and every setuid/setgid bit;
#   - keeps the unprivileged user `developer` (uid 1000) that Trinity's agent server runs as;
#   - bakes tools in at build time, because the agent can no longer apt-get at runtime;
#   - writes the two root-owned policy files that Trinity's startup.sh would write with sudo
#     (guardrails runtime config, Claude Code routing pins), so they hold real values without sudo;
#   - adds a self-test that runs before the agent starts and refuses to start it if uid is 0 or
#     `sudo -n true` succeeds.
#
# Build it with ./build.sh (checks the base tag against release.json, prints the image digest).
# See README.md for how to point Trinity at the result and for the trade-offs.

ARG BASE_IMAGE=ghcr.io/abilityai/trinity-agent-base
# The tested upstream tag (release.json: tested_upstream.tag). build.sh refuses other tags unless --force.
ARG BASE_TAG=v1.1.0-rc1
FROM ${BASE_IMAGE}:${BASE_TAG}

ARG BASE_IMAGE
ARG BASE_TAG
# Debian packages baked in at build time (space separated). Agents cannot install packages at runtime.
ARG EXTRA_APT_PACKAGES="dnsutils iputils-ping netcat-openbsd less procps"
# Packages from build.sh --profile (browser, k8s). Kept apart from EXTRA_APT_PACKAGES so a profile never drops the defaults.
ARG PROFILE_APT_PACKAGES=""
ARG PROFILES=""
# Python packages installed system-wide, root-owned, so the agent cannot replace them (pin: name==version).
ARG EXTRA_PIP_PACKAGES=""
# Optional kubectl release to bake in (for example v1.31.4). Empty skips it. Verified against the published sha256.
ARG KUBECTL_VERSION=""
# Egress proxy for agent traffic (layer/egress-proxy), for example http://172.28.0.1:3128. Empty: no proxy.
ARG EGRESS_PROXY=""
# Destinations that bypass the proxy: Trinity's own services on the agent bridge, the host gateway, and the
# determinity gateway and model gateway containers at their compose addresses (the proxy refuses private addresses).
ARG EGRESS_NO_PROXY="localhost,127.0.0.1,backend,mcp-server,otel-collector,172.28.0.1,172.28.255.250,172.28.255.251"
# Model gateway (layer/model-gateway), for example http://172.28.255.251:8791, and the AWS region it signs for.
# Set both to run Claude Code on Amazon Bedrock with no AWS credential in the container: the base URL is pinned in
# Claude Code's routing drop-in and a second root-owned drop-in turns Bedrock mode on. Empty: Anthropic API as before.
ARG MODEL_GATEWAY_URL=""
ARG MODEL_GATEWAY_REGION=""

LABEL org.opencontainers.image.title="determinity hardened Trinity agent image" \
      org.opencontainers.image.base.name="${BASE_IMAGE}:${BASE_TAG}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.determinity.hardened="no-sudo,no-setuid" \
      io.determinity.base-tag="${BASE_TAG}" \
      io.determinity.profiles="${PROFILES}"

USER root

# 1. Tools first (apt still works here), then sudo goes. A package listed in EXTRA_APT_PACKAGES that pulls in
#    sudo is removed again by the purge below, and the assertions at the end fail the build if any of it is left.
RUN set -eu; \
    apt-get update; \
    if [ -n "${EXTRA_APT_PACKAGES}${PROFILE_APT_PACKAGES}" ]; then apt-get install -y --no-install-recommends ${EXTRA_APT_PACKAGES} ${PROFILE_APT_PACKAGES}; fi; \
    if [ -n "${KUBECTL_VERSION}" ]; then \
        arch="$(dpkg --print-architecture)"; \
        curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${arch}/kubectl"; \
        echo "$(curl -fsSL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${arch}/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c -; \
        chmod 0755 /usr/local/bin/kubectl; \
    fi; \
    if [ -n "${EXTRA_PIP_PACKAGES}" ]; then /usr/local/bin/python3 -m pip install --no-cache-dir ${EXTRA_PIP_PACKAGES}; fi; \
    gpasswd -d developer sudo || true; \
    SUDO_FORCE_REMOVE=yes apt-get purge -y sudo; \
    apt-get autoremove -y; \
    rm -rf /var/lib/apt/lists/*; \
    rm -rf /etc/sudoers /etc/sudoers.d /etc/sudoers.dpkg-old /etc/sudoers.dpkg-dist; \
    find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec chmod ug-s {} +; \
    if command -v sudo; then echo "sudo is still installed" >&2; exit 1; fi; \
    if [ -e /etc/sudoers ] || [ -e /etc/sudoers.d ]; then echo "sudoers is still present" >&2; exit 1; fi; \
    if id -nG developer | tr ' ' '\n' | grep -qx sudo; then echo "developer is still in group sudo" >&2; exit 1; fi; \
    if [ -n "$(find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -print -quit)" ]; then echo "setuid/setgid files remain" >&2; exit 1; fi

# 2. The root-owned policy files Trinity's startup.sh writes with sudo at boot. Without sudo that write fails and
#    the image's copies stay, so write them here with the values this image should run with:
#    - guardrails runtime config: the image baseline (per-agent AGENT_GUARDRAILS overrides no longer apply);
#    - Claude Code routing pins: the proxy below, so Claude Code uses the egress proxy and nothing an agent
#      writes in its own settings files can point it elsewhere; with MODEL_GATEWAY_URL also the Bedrock base URL;
#    - with MODEL_GATEWAY_URL: Bedrock mode as policy env, which beats user, project and process env.
RUN set -eu; \
    if [ -f /opt/trinity/hooks/write-runtime-config.py ]; then \
        env -i /usr/local/bin/python3 -I -S /opt/trinity/hooks/write-runtime-config.py; \
    fi; \
    if [ -f /opt/trinity/hooks/write-routing-env.py ]; then \
        env -i HTTPS_PROXY="${EGRESS_PROXY}" HTTP_PROXY="${EGRESS_PROXY}" https_proxy="${EGRESS_PROXY}" http_proxy="${EGRESS_PROXY}" \
            NO_PROXY="${EGRESS_NO_PROXY}" no_proxy="${EGRESS_NO_PROXY}" ANTHROPIC_BEDROCK_BASE_URL="${MODEL_GATEWAY_URL}" \
            /usr/local/bin/python3 -I -S /opt/trinity/hooks/write-routing-env.py; \
    fi; \
    if [ -n "${MODEL_GATEWAY_URL}" ]; then \
        [ -n "${MODEL_GATEWAY_REGION}" ] || { echo "MODEL_GATEWAY_REGION is required with MODEL_GATEWAY_URL" >&2; exit 1; }; \
        install -d -m 0755 /etc/claude-code/managed-settings.d; \
        /usr/local/bin/python3 -I -S -c 'import json,os,sys; p="/etc/claude-code/managed-settings.d/61-model-gateway.json"; f=open(p,"w"); json.dump({"env": {"CLAUDE_CODE_USE_BEDROCK": "1", "CLAUDE_CODE_SKIP_BEDROCK_AUTH": "1", "AWS_REGION": sys.argv[1]}}, f, indent=2, sort_keys=True); f.close(); os.chmod(p, 0o444)' "${MODEL_GATEWAY_REGION}"; \
    fi

# Every other tool (git, curl, pip, npm) reads the proxy from the environment. Trinity copies a container's
# Config.Env when it recreates an agent, so a new proxy value needs a rebuild and an agent recreate.
ENV HTTPS_PROXY=${EGRESS_PROXY} HTTP_PROXY=${EGRESS_PROXY} https_proxy=${EGRESS_PROXY} http_proxy=${EGRESS_PROXY} \
    NO_PROXY=${EGRESS_NO_PROXY} no_proxy=${EGRESS_NO_PROXY}

# 3. Self-test and entrypoint. Root-owned, read/execute only: the agent cannot edit them.
COPY --chown=root:root determinity-selftest determinity-entry /usr/local/bin/
RUN chmod 0555 /usr/local/bin/determinity-selftest /usr/local/bin/determinity-entry

USER developer
WORKDIR /home/developer
# The build fails here if the image still offers a way to root.
RUN /usr/local/bin/determinity-selftest --strict

# Trinity creates agent containers without overriding the entrypoint or command, so every agent passes the
# self-test before Trinity's own startup script runs. A failing self-test stops the container (exit 78).
ENTRYPOINT ["/usr/local/bin/determinity-entry"]
CMD ["/app/startup.sh"]
