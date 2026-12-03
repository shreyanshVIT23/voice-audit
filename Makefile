IMAGE := voice-audit

.PHONY: run build test lint

## One command: build the image and run the audit end-to-end on sample data.
## out/ is created first: if Docker creates a missing bind-mount source it is
## owned by root, and the container's non-root user could not write to it.
run: build
	mkdir -p out
	docker run --rm -v "$(CURDIR)/out:/app/out" $(IMAGE)

build:
	docker build -t $(IMAGE) .

test:
	uv run pytest

lint:
	uv run ruff check
	uv run ruff format --check
	uv run mypy src
