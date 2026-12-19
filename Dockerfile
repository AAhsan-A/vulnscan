# vulnscan: a self-contained image with every scanner preinstalled.
# Build:  docker compose build
# Run:    docker compose up    then open http://127.0.0.1:8000
FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive PIP_NO_CACHE_DIR=1

# Scanners and the libraries testssl.sh and WeasyPrint need.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap nikto sslscan whatweb \
        openssl dnsutils bsdextrautils procps coreutils \
        git curl unzip ca-certificates \
        libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 libffi8 \
    && rm -rf /var/lib/apt/lists/*

# testssl.sh (a shell script, pinned to the repo)
RUN git clone --depth 1 https://github.com/testssl/testssl.sh /opt/testssl \
    && ln -sf /opt/testssl/testssl.sh /usr/local/bin/testssl.sh

# nuclei: fetch the latest release binary (best effort; the tool still runs
# without it and simply reports nuclei as skipped).
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in amd64) n=amd64;; arm64) n=arm64;; *) n=amd64;; esac; \
    ver="$(curl -fsSL https://api.github.com/repos/projectdiscovery/nuclei/releases/latest \
          | grep -oP '\"tag_name\": \"v\K[^\"]+' || true)"; \
    if [ -n "$ver" ]; then \
        curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${ver}/nuclei_${ver}_linux_${n}.zip" -o /tmp/n.zip \
        && unzip -o /tmp/n.zip nuclei -d /usr/local/bin/ \
        && chmod +x /usr/local/bin/nuclei \
        && rm -f /tmp/n.zip; \
    fi
# Nuclei templates (best effort at build; also refreshable at runtime).
RUN nuclei -update-templates >/dev/null 2>&1 || true

WORKDIR /app
COPY . /app
RUN pip install -e .

ENV VULNSCAN_DATA=/data VULNSCAN_CONFIG=/data/vulnscan.yml
VOLUME ["/data"]
EXPOSE 8000

CMD ["python", "-m", "vulnscan.web", "--host", "0.0.0.0", "--port", "8000"]
