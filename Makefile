IMAGE := voice-audit

.PHONY: run build test lint

## One command: build the image and run the audit end-to-end on sample data.
run: build
	docker run --rm -v "$(CURDIR)/out:/app/out" $(IMAGE)

build:
	docker build -t $(IMAGE) .

test:
	uv run pytest

lint:
	uv run ruff check
	uv run ruff format --check
	uv run mypy src
