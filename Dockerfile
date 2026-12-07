FROM ghcr.io/integrena/integrena-runtime:0.1.0

USER root
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY src/ ./src/
COPY config/ ./config/

RUN uv sync --frozen --no-dev \
    && chown -R 10001:10001 /app

USER 10001
ENTRYPOINT ["python", "-m"]
