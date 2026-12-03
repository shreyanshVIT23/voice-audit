# syntax=docker/dockerfile:1
# Multi-stage build following https://docs.astral.sh/uv/guides/integration/docker/
#
# Base images are pinned by tag AND digest for reproducible builds.
# ARGs used in FROM must be declared before the first FROM. COPY --from does
# not expand ARGs, so uv is pulled in through a named stage.
ARG PYTHON_IMAGE=python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.12@sha256:9a080616fc96583cc7014041433121eec66b0e00d255a25b4d9ba81397716fbb

FROM ${UV_IMAGE} AS uv

# ---------------------------------------------------------------- builder
FROM ${PYTHON_IMAGE} AS builder
COPY --from=uv /uv /uvx /bin/
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0 \
    UV_NO_DEV=1

WORKDIR /app

# Dependency layer: changes only when the lockfile changes.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    uv sync --frozen --no-install-project --no-editable

# Project layer. --locked fails the build if uv.lock is stale.
COPY . /app
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-editable

# ---------------------------------------------------------------- runtime
FROM ${PYTHON_IMAGE}

RUN useradd --create-home --uid 1000 app

COPY --from=builder --chown=app:app /app/.venv /app/.venv
COPY --chown=app:app policies/ /app/policies/
COPY --chown=app:app data/sample/ /app/data/sample/

ENV PATH="/app/.venv/bin:$PATH"
WORKDIR /app
USER app

ENTRYPOINT ["voice-audit"]
# Default: audit the bundled sample and score it against its labels.
# Output lands in /app/out (bind-mounted by `make run`).
CMD ["demo", "--out", "/app/out"]
