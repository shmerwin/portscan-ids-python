# syntax=docker/dockerfile:1

# --- build stage: turn the source tree into a wheel ----------------------------
FROM python:3.12-slim-trixie AS build
WORKDIR /src
RUN pip install --no-cache-dir build
COPY pyproject.toml README.md ./
COPY src ./src
RUN python -m build --wheel --outdir /dist

# --- runtime stage --------------------------------------------------------------
FROM python:3.12-slim-trixie

LABEL org.opencontainers.image.title="portscan-ids" \
      org.opencontainers.image.description="Learning project: TCP connect port scanner and SYN-scan IDS" \
      org.opencontainers.image.source="https://github.com/shmerwin/portscan-ids-python" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# libpcap lets scapy compile BPF capture filters such as "tcp"
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpcap0.8t64 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl

# Unprivileged by default: "scan" needs no privileges at all.
# "monitor" needs raw sockets; run it with "--user 0 --cap-drop ALL --cap-add NET_RAW"
# (see README), so the container gets exactly one extra capability and nothing else.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app
USER app

ENTRYPOINT ["portscan-ids"]
CMD ["--help"]
