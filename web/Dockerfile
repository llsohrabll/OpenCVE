FROM python:3.12-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS base
LABEL org.opencontainers.image.version="1.2.0-rc.3"
ENV OPENCVE_VERSION=v3.1.0 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app/opencve/web
COPY requirements.lock /tmp/requirements.lock
RUN python -m pip install --no-cache-dir --require-hashes --no-deps -r /tmp/requirements.lock \
    && python -m pip check \
    && install -d -o www-data -g www-data /app/static /app/health \
    && touch /app/health/.initialized \
    && install -d -o 50000 -g root /app/repositories
RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN python -I monitoring/build_identity.py > /app/opencve/web-source.sha256
USER www-data
EXPOSE 8000
CMD ["gunicorn", "--config", "login_epoch.py", "opencve.wsgi", "--bind", "0.0.0.0:8000", "--workers", "2", "--timeout", "120", "--access-logfile", "-", "--access-logformat", "%(h)s %(m)s %(s)s %(L)s"]

# Optional Matrix sender. Only this image contains the encryption library.
FROM base AS matrix
USER root
COPY requirements-matrix.lock /tmp/requirements-matrix.lock
RUN python -m pip install --no-cache-dir --require-hashes --no-deps -r /tmp/requirements-matrix.lock \
    && python -m pip check \
    && install -d -o www-data -g www-data -m 700 /app/matrix-state
USER www-data
CMD ["python", "manage.py", "matrix_worker"]

# The default image stays last.
FROM base AS web
