#!/bin/sh
# Run the pq-scan lab in Docker, from pq-scan/:
#   ./tests/lab/run-lab.sh            check every scenario
#   ./tests/lab/run-lab.sh --save     also save raw probe output to tests/fixtures/raw/ (pick files from there for fixtures)
cd "$(dirname "$0")/../.." || exit 1
if [ "$1" = "--save" ]; then
  mkdir -p tests/fixtures/raw
  exec docker run --rm -e SAVE_RAW=1 -v "$PWD":/app:ro -v "$PWD/tests/fixtures/raw":/out alpine:3.22 \
    sh -c "sh /app/tests/lab/lab.sh; rc=\$?; chown -R $(id -u):$(id -g) /out; exit \$rc"
fi
exec docker run --rm -v "$PWD":/app:ro alpine:3.22 sh /app/tests/lab/lab.sh
