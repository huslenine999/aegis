FROM docker:29.10-cli@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25 AS docker-cli

FROM python:3.15.2-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c

WORKDIR /app
ENV AEGIS_DATA_DIR=/data \
    AEGIS_ENV=production \
    AEGIS_HOST=0.0.0.0 \
    AEGIS_REQUIRE_AUTH=true \
    AEGIS_REQUIRE_REDIS=true \
    AEGIS_REQUIRE_WORKER=true \
    AEGIS_REQUIRE_NOTIFIER=true \
    FORWARDED_ALLOW_IPS=127.0.0.1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH=/app/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app:/app/app \
    PYTHONUNBUFFERED=1

COPY pyproject.toml uv.lock ./
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
RUN apt-get update \
    && apt-get install --no-install-recommends -y git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && /usr/local/bin/python -m pip install --no-cache-dir "uv==0.11.25" \
    && UV_PROJECT_ENVIRONMENT=/app/.venv /usr/local/bin/uv sync --locked --no-dev --extra scanner --no-install-project \
    && /usr/local/bin/python -m pip uninstall -y uv \
    && groupadd --system aegis \
    && useradd --system --gid aegis --create-home --home-dir /home/aegis aegis \
    && mkdir -p /data \
    && chown aegis:aegis /data

COPY --chown=aegis:aegis app ./app
COPY --chown=aegis:aegis rules ./rules
COPY --chown=aegis:aegis policy_engine.py aegis.yml ./
USER aegis

EXPOSE 5001

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5001/ready', timeout=3)"]

ENTRYPOINT ["python", "-m", "app.preflight"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "5001"]
