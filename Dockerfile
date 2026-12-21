FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 SENTINEL_DB=/app/data/lake.duckdb SENTINEL_RUNBOOKS=/app/data/runbooks
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY ui ./ui
RUN pip install ".[api]" && useradd -r -u 10001 sentinel && mkdir -p /app/data && chown -R sentinel /app
USER sentinel
# generate the synthetic lake at build time so the container starts instantly
RUN sentinel init
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["sentinel", "serve", "--host", "0.0.0.0", "--port", "8000"]
