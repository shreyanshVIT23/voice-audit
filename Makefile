IMAGE := voice-audit

.PHONY: run bench build test lint

## One command: build the image and run the audit end-to-end on sample data.
## out/ is created first: if Docker creates a missing bind-mount source it is
## owned by root. The container runs as the invoking host user, so it can
## write into out/ whatever that uid is (the image's own non-root user is
## uid 1000, which only matches some hosts), and the outputs belong to you.
## The image's virtualenv is world-readable, so any uid can run it.
DOCKER_USER := --user "$$(id -u):$$(id -g)"
run: build
	mkdir -p out
	docker run --rm $(DOCKER_USER) -v "$(CURDIR)/out:/app/out" $(IMAGE)

## Stress benchmark: 100k labelled calls (one simulated day), audited with
## 1, 2 and 4 workers plus once without labels, each in its own process with
## data on the container's filesystem (see scripts/bench.sh). Prints a
## Markdown table and saves it to out/bench/table.md.
BENCH_CALLS ?= 100000
bench: build
	mkdir -p out
	docker run --rm $(DOCKER_USER) -e BENCH_CALLS=$(BENCH_CALLS) -v "$(CURDIR)/out:/app/out" \
	  -v "$(CURDIR)/scripts:/app/scripts:ro" --entrypoint sh $(IMAGE) /app/scripts/bench.sh

build:
	docker build -t $(IMAGE) .

test:
	uv run pytest

lint:
	uv run ruff check
	uv run ruff format --check
	uv run mypy src
