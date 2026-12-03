#!/bin/sh
# Stress benchmark, run inside the voice-audit image (see `make bench`).
#
# - Data lives on the container's own filesystem (/tmp), not on the host bind
#   mount: on Docker Desktop for Windows, bind-mount I/O is slow and serial,
#   and it throttled the parent process in an earlier run.
# - Each configuration is its own process, so each summary's peak memory
#   (ru_maxrss) belongs to that run only.
# - "nolabels-1" audits without ground truth: the production case, showing
#   what memory costs without evaluation.
# Only the summaries and the table are copied to /app/out/bench.
set -eu

CALLS="${BENCH_CALLS:-100000}"
WORK=/tmp/bench
OUT=/app/out/bench
DATA="$WORK/data"

voice-audit generate --count "$CALLS" --seed 42 --out "$DATA"

run() {  # run NAME WORKERS [extra audit args...]
    name=$1
    workers=$2
    shift 2
    voice-audit audit --input "$DATA/calls.jsonl" --out "$WORK/$name" \
        --workers "$workers" "$@" > "$WORK/$name.txt"
    head -n 1 "$WORK/$name.txt"
    mkdir -p "$OUT/$name"
    cp "$WORK/$name/summary.json" "$OUT/$name/summary.json"
}

for w in 1 2 4; do
    run "workers-$w" "$w" --labels "$DATA/labels.jsonl"
done
run nolabels-1 1

voice-audit compare "$OUT/workers-1/summary.json" "$OUT/workers-2/summary.json" \
    "$OUT/workers-4/summary.json" "$OUT/nolabels-1/summary.json" \
    | tee "$OUT/table.md"
