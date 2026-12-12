
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base

RUN apt-get update && apt-get install -y --no-install-recommends --only-upgrade \
        libc-bin libc6 libpcre2-8-0 libssl3t64 libzstd1 openssl openssl-provider-legacy zlib1g && \
    rm -rf /var/lib/apt/lists/*

FROM base AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY requirements-dev.lock /build/
RUN python -m pip install --no-compile --root-user-action=ignore --require-hashes --only-binary=:all: --requirement /build/requirements-dev.lock && \
    python -m pip check

COPY pyproject.toml README.md LICENSE Dockerfile requirements.lock /build/
COPY app /build/app
COPY alembic.ini /build/alembic.ini
COPY migrations /build/migrations

RUN python -I -S /build/app/installation.py --seal-build /build /build/core.json && \
    python -m pip wheel --no-deps --no-build-isolation --wheel-dir /dist .

FROM base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN addgroup --system app && adduser --system --ingroup app app
WORKDIR /app

COPY --chown=app:app requirements.lock /app/
RUN python -m pip install --no-compile --root-user-action=ignore --require-hashes --only-binary=:all: --requirement /app/requirements.lock

COPY alembic.ini /app/alembic.ini
COPY migrations /app/migrations
COPY --from=builder /build/core.json /usr/local/share/istrust/core.json
COPY --from=builder /build/app/installation.py /usr/local/bin/istrust-entrypoint.py
COPY app/static /usr/local/lib/python3.12/site-packages/app/static
COPY app/templates /usr/local/lib/python3.12/site-packages/app/templates
COPY --from=builder /dist/istrust-*.whl /tmp/

RUN python -m pip install --no-compile --no-deps --root-user-action=ignore /tmp/istrust-*.whl && \
    python -m pip check && \
    python -m pip uninstall --yes --root-user-action=ignore pip && \
    python -c "import shutil, sysconfig; from pathlib import Path; shutil.rmtree(Path(sysconfig.get_path('stdlib')) / 'ensurepip')" && \
    rm -f /tmp/istrust-*.whl && \
    mkdir -p /data/keys && ln -s /data /app/data && \
    ln -s /usr/local/lib/python3.12/site-packages/app /app/app && chown -R app:app /data

# The web process and mail worker never need to elevate through OS utilities.
RUN find /usr /opt /app -xdev -type f -perm /6000 -exec chmod a-s {} +

USER app
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD python -c "import json, urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3); assert json.loads(r.read())['status']=='ok'"
STOPSIGNAL SIGTERM
ENTRYPOINT ["python", "-I", "-S", "/usr/local/bin/istrust-entrypoint.py"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--no-access-log"]
