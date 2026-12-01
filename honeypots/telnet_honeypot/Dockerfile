FROM python:3.11.18-slim-trixie@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

# Base images are pinned by digest, so Debian security fixes published after
# that digest are applied here instead of waiting for the next base refresh.
RUN apt-get -o APT::Update::Error-Mode=any update \
    && apt-get upgrade --yes --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HONEYPOT_TYPE=telnet \
    HONEYPOT_PORT=2323

WORKDIR /app
COPY honeypots/telnet_honeypot/requirements.lock /tmp/requirements.lock
RUN python -m pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock \
    && rm /tmp/requirements.lock \
    && python -m pip uninstall --yes setuptools wheel pip \
    && mkdir -p core honeypots/telnet_honeypot \
    && touch core/__init__.py honeypots/__init__.py honeypots/telnet_honeypot/__init__.py \
    && groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin appuser
COPY core/reactor_manager.py core/event_schema.py ./core/
COPY honeypots/base.py honeypots/standalone.py ./honeypots/
COPY honeypots/telnet_honeypot/app.py honeypots/telnet_honeypot/shell.py ./honeypots/telnet_honeypot/

USER 10001:10001
EXPOSE 2323
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=10s \
    CMD ["python", "-m", "honeypots.standalone", "--healthcheck"]
CMD ["python", "-m", "honeypots.standalone"]
