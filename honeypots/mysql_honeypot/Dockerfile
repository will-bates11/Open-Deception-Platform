FROM python:3.11.15-slim-trixie@sha256:baf89808ec37adeaab83cec287adb4a2afa4a11c1d51e961c7ec737877e61af6

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HONEYPOT_TYPE=mysql \
    HONEYPOT_PORT=3307

WORKDIR /app
COPY honeypots/mysql_honeypot/requirements.lock /tmp/requirements.lock
RUN python -m pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock \
    && rm /tmp/requirements.lock \
    && python -m pip uninstall --yes setuptools wheel pip \
    && mkdir -p core honeypots/mysql_honeypot \
    && touch core/__init__.py honeypots/__init__.py honeypots/mysql_honeypot/__init__.py \
    && groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin appuser
COPY core/reactor_manager.py core/event_schema.py ./core/
COPY honeypots/base.py honeypots/standalone.py ./honeypots/
COPY honeypots/mysql_honeypot/app.py ./honeypots/mysql_honeypot/

USER 10001:10001
EXPOSE 3307
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=10s \
    CMD ["python", "-m", "honeypots.standalone", "--healthcheck"]
CMD ["python", "-m", "honeypots.standalone"]
