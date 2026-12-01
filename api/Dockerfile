FROM python:3.11.18-slim-trixie@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS builder

WORKDIR /build
COPY requirements.lock .
RUN python -m pip install --no-cache-dir --require-hashes --prefix=/install -r requirements.lock

FROM python:3.11.18-slim-trixie@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

# Base images are pinned by digest, so Debian security fixes published after
# that digest are applied here instead of waiting for the next base refresh.
RUN apt-get -o APT::Update::Error-Mode=any update \
    && apt-get upgrade --yes --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY --from=builder /install /usr/local
COPY api/ ./api/
COPY core/ ./core/
COPY honeypots/ ./honeypots/
COPY config/ ./config/
# Bundled plugins ship in the image so they load without a bind mount. Mounting
# a directory at /app/plugins replaces them with a custom set.
COPY plugins/ ./plugins/

RUN python -m pip uninstall --yes setuptools wheel pip \
    && groupadd --gid 1000 appuser \
    && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/data \
    && chown -R 1000:1000 /app/data

USER 1000:1000

EXPOSE 5000 2121 2222 2323 2525 3307 8080
EXPOSE 5353/udp

HEALTHCHECK --interval=30s --timeout=10s --retries=3 --start-period=15s \
    CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:5000/health', timeout=5).read()"]

CMD ["uvicorn", "api.app:app", "--host", "0.0.0.0", "--port", "5000"]
