#!/bin/sh
# Every check to run before pushing. From pq-scan/:  ./tests/check-before-push.sh
# Needs Docker. Scans only local lab servers and www.albinsblog.com.
cd "$(dirname "$0")/.." || exit 1
fails=0
step(){ printf "%-55s" "$1"; shift; if out=$("$@" 2>&1); then echo "PASS"; else echo "FAIL"; echo "$out" | tail -15 | sed 's/^/    /'; fails=$((fails+1)); fi; }

step "1. Unit tests"                        python3 -m unittest discover -s tests -t .
step "2. Lab: every rule vs local servers"   ./tests/lab/run-lab.sh
step "3. Real site scan (www.albinsblog.com)" sh -c 'python3 pq_scan.py -q www.albinsblog.com | grep -q "hybrid (X25519MLKEM768)"'
step "4. Exit code for CI (--fail-on low = 1)" sh -c 'python3 pq_scan.py -q www.albinsblog.com --fail-on low >/dev/null; [ $? -eq 1 ]'
step "5. Works on Python 3.8 (oldest supported)" docker run --rm -v "$PWD":/app:ro -w /app -e PYTHONDONTWRITEBYTECODE=1 python:3.8-alpine \
     python -m unittest discover -s tests -t .
step "6. Clear message without OpenSSL 3.5 or Docker" sh -c 'python3 pq_scan.py --no-docker www.albinsblog.com 2>&1 | grep -q "needs OpenSSL 3.5"'
step "7. Fresh copy works (only files git would push)" sh -c '
  d=$(mktemp -d); cd .. && git ls-files --others --cached --exclude-standard | tar -cf - -T - | tar -xf - -C "$d" &&
  cd "$d/pq-scan" && python3 -m unittest discover -s tests -t . >/dev/null 2>&1; rc=$?; rm -rf "$d"; exit $rc'
step "8. CBOM, SARIF, Action files"             ./tests/check-phase7.sh
step "9. No private keys or junk in the push" sh -c '
  cd .. && ! git ls-files --others --cached --exclude-standard | grep -E "__pycache__|\.pyc$|fixtures/raw/|\.key$|\.p12$" &&
  ! git ls-files --others --cached --exclude-standard | xargs grep -lE "^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----" 2>/dev/null | grep -v check-before-push'

echo
[ $fails -eq 0 ] && echo "All checks passed. Safe to push." || echo "$fails check(s) failed."
exit $fails
