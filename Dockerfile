FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY pyproject.toml requirements.txt README.md ./
COPY src ./src

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r requirements.txt \
    && /opt/venv/bin/pip install --no-deps .


FROM python:3.12-slim AS runtime

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RCA_MODE=local \
    RCA_STATE_DIR=/tmp/.rca_platform

RUN groupadd --gid 1000 rcaplatform \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/sh rcaplatform

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=rcaplatform:rcaplatform policies ./policies
COPY --chown=rcaplatform:rcaplatform data ./data
COPY --chown=rcaplatform:rcaplatform evals ./evals
COPY --chown=rcaplatform:rcaplatform artifacts ./artifacts

USER 1000:1000
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3).read()"]

CMD ["uvicorn", "rca_platform.api.app:app", "--host", "0.0.0.0", "--port", "8080"]
