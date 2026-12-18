# syntax=docker/dockerfile:1
# One image, four entrypoints: pqc-posture-mcp (default), pqc-skills-mcp, pqc-all-mcp, and pqc-remote-mcp.
# TLS is terminated by your reverse proxy; the container speaks plain HTTP on an
# internal Docker network only and publishes no ports. The base image is pinned
# by digest (immutable); Dependabot's docker updates bump the digest.
FROM python:3.15-slim-trixie@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN python -m pip wheel --wheel-dir /wheels .

FROM python:3.15-slim-trixie@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    MCP_TRANSPORT=http MCP_HOST=0.0.0.0 PQC_DATA_DIR=/data SKILLS_REQUIRE_MANIFEST=1
RUN useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin mcp \
 && mkdir -p /data && chown 10001:10001 /data
COPY --from=build /wheels /wheels
RUN python -m pip install /wheels/*.whl && rm -rf /wheels
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8711 8712 8713
CMD ["pqc-posture-mcp"]
