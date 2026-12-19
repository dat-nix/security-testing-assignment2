FROM python:3.11-slim-bookworm

COPY --from=ghcr.io/astral-sh/uv:0.13.12 /uv /uvx /bin/
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

COPY . .
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin docshield \
    && chmod 0555 /app/docker-entrypoint.sh

ENV PATH="/app/.venv/bin:$PATH"
USER 10001:10001
EXPOSE 5000
ENTRYPOINT ["/app/docker-entrypoint.sh"]
