# syntax=docker/dockerfile:1
# One image, four entrypoints: pqc-posture-mcp (default), pqc-skills-mcp, pqc-all-mcp, and pqc-remote-mcp.
# TLS is terminated by your reverse proxy; the container speaks plain HTTP on an
# internal Docker network only and publishes no ports. Base images are pinned
# by digest (immutable); Dependabot's docker updates bump the digests.
#
# Supply chain: runtime dependencies are installed ONLY from uv.lock (exported with
# hashes, installed with pip --require-hashes --no-deps), so the image runs exactly the
# dependency set CI tested. The build backend (hatchling) is hash-locked too
# (requirements/build-backend.txt). Nothing is resolved live.
# The project wheel itself is installed through a SHA-512-pinned line (/wheels/project.txt),
# so the runtime stage verifies the exact file the build stage produced.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.14-slim-trixie@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604 AS build
# Reproducible wheel timestamps; CI passes the commit time (default: 1980-01-01, the zip epoch).
ARG SOURCE_DATE_EPOCH=315532800
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 UV_NO_CACHE=1 UV_PYTHON_DOWNLOADS=never
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
COPY requirements/build-backend.txt ./requirements/build-backend.txt
COPY man ./man
COPY src ./src
RUN mkdir -p /wheels \
 && uv export --frozen --no-dev --no-emit-project --format requirements-txt -o /wheels/requirements.txt \
 && uv build --wheel --out-dir /wheels --require-hashes --build-constraints requirements/build-backend.txt \
 && set -- /wheels/pqc_posture_mcp-*.whl && test "$#" -eq 1 \
 && sha512sum "$1" > /tmp/project.sha512 && read -r h _ < /tmp/project.sha512 \
 && printf '%s --hash=sha512:%s\n' "$1" "$h" > /wheels/project.txt

FROM python:3.14-slim-trixie@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    MCP_TRANSPORT=http MCP_HOST=0.0.0.0 PQC_DATA_DIR=/data SKILLS_REQUIRE_MANIFEST=1 \
    PQC_SSH_NEGOTIATE=1
# openssh-client: lets the SSH probe complete a real key exchange (PQC_SSH_NEGOTIATE=1, KEX only,
# never authenticates) so grade S is verified instead of "advertised_unverified".
# The build fails unless the openssl CLI and Python's linked OpenSSL are both >= 3.5 (ML-KEM TLS).
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client openssl \
 && rm -rf /var/lib/apt/lists/* \
 && openssl version && ssh -V \
 && openssl version | grep -Eq '^OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9])\.' \
 && python -c "import ssl,sys; v=ssl.OPENSSL_VERSION_INFO; print(ssl.OPENSSL_VERSION); sys.exit(0 if v[:2] >= (3, 5) else 1)" \
 && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin mcp \
 && mkdir -p /data && chown 10001:10001 /data
COPY --from=build /wheels /wheels
RUN python -m pip install --require-hashes --no-deps -r /wheels/requirements.txt \
 && python -m pip install --require-hashes --only-binary :all: --no-deps -r /wheels/project.txt \
 && python -m pip check \
 && rm -rf /wheels
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8711 8712 8713
# TCP liveness on MCP_PORT (default 8711). Set MCP_PORT when running another entrypoint
# (pqc-skills-mcp 8712, pqc-all-mcp / pqc-remote-mcp 8713). Always healthy for stdio transport.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import os,socket,sys; sys.exit(0) if os.environ.get('MCP_TRANSPORT','stdio')!='http' else socket.create_connection(('127.0.0.1', int(os.environ.get('MCP_PORT','8711'))), 2).close()"]
CMD ["pqc-posture-mcp"]
