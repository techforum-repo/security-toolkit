#!/bin/sh
# Used by check-before-push.sh: a config run renders a CBOM and SARIF, and the action files parse.
set -e
d=$(mktemp -d)
printf 'fail-on = never\nssh://github.com\n' > "$d/c.conf"
python3 pq_scan.py -q -c "$d/c.conf" --format cbom | grep -q '"specVersion": "1.6"'
python3 pq_scan.py -q -c "$d/c.conf" --format sarif | grep -q '"version": "2.1.0"'
python3 - <<'PY'
try:
    import yaml
except ImportError:
    raise SystemExit(0)            # PyYAML not installed: skip the syntax check
for f in ("action.yml", "docs/github-workflow.yml", "../.github/workflows/pq-scan-test.yml", "../.github/workflows/pq-scan-release.yml"):
    yaml.safe_load(open(f))
PY
rm -rf "$d"
