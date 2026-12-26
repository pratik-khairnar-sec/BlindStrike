# syntax=docker/dockerfile:1.7
FROM python:3.12-slim

ARG VERSION=8.0.0

LABEL org.opencontainers.image.title="BlindStrike" \
      org.opencontainers.image.description="Time-Based & Boolean Blind SQL Injection Assessment Framework (39 modular features)" \
      org.opencontainers.image.url="https://github.com/pratik-khairnar-sec/BlindStrike" \
      org.opencontainers.image.source="https://github.com/pratik-khairnar-sec/BlindStrike" \
      org.opencontainers.image.documentation="https://pratik-khairnar-sec.github.io/BlindStrike/" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Pratik Sanjay Khairnar (@pratikkhairnarsec)" \
      org.opencontainers.image.version="${VERSION}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml setup.py MANIFEST.in requirements.txt LICENSE LEGAL_NOTICE.md README.md ./
COPY blindstrike.py blindstrike_ext.py ./
COPY blindstrike_pkg/ ./blindstrike_pkg/
COPY payloads/ ./payloads/

RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin blindstrike \
    && mkdir -p /work \
    && chown -R blindstrike:blindstrike /work

USER blindstrike
WORKDIR /work

ENTRYPOINT ["blindstrike"]
CMD ["--help"]
