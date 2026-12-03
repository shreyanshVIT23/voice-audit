IMAGE := voice-audit

.PHONY: run bench build test lint

## One command: build the image and run the audit end-to-end on sample data.
## out/ is created first: if Docker creates a missing bind-mount source it is
## owned by root, and the container's non-root user could not write to it.
run: build
	mkdir -p out
	docker run --rm -v "$(CURDIR)/out:/app/out" $(IMAGE)

## Stress benchmark: 100k labelled calls (one simulated day), audited with
## 1, 2 and 4 workers plus once without labels, each in its own process with
## data on the container's filesystem (see scripts/bench.sh). Prints a
## Markdown table and saves it to out/bench/table.md.
BENCH_CALLS ?= 100000
bench: build
	mkdir -p out
	docker run --rm -e BENCH_CALLS=$(BENCH_CALLS) -v "$(CURDIR)/out:/app/out" \
	  -v "$(CURDIR)/scripts:/app/scripts:ro" --entrypoint sh $(IMAGE) /app/scripts/bench.sh

build:
	docker build -t $(IMAGE) .

test:
	uv run pytest

lint:
	uv run ruff check
	uv run ruff format --check
	uv run mypy src
