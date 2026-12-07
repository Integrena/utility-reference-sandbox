FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    PATH="/utility/.venv/bin:$PATH"

COPY --from=ghcr.io/astral-sh/uv:0.6.3 /uv /usr/local/bin/uv

WORKDIR /utility
COPY pyproject.toml uv.lock ./
COPY src/ ./src/
COPY config/ ./config/

RUN uv sync --frozen --no-dev \
    && groupadd --gid 10001 integrena \
    && useradd --create-home --uid 10001 --gid 10001 integrena \
    && chown -R 10001:10001 /utility

USER 10001:10001
ENTRYPOINT ["python", "-m"]
