#!/bin/sh
# Start the pq-scan web UI. Linux, macOS and other Unix systems; needs only Python 3.8+.
#   ./start.sh                 open the UI in your browser (http://127.0.0.1:8765)
#   ./start.sh --port 9000     any `pq_scan.py ui` option works here
# For the command line instead: python3 pq_scan.py --help
set -eu

cd "$(dirname "$0")"

# --- Python 3.8+
PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then
    PY=$c; break
  fi
done
if [ -z "$PY" ]; then
  echo "pq-scan needs Python 3.8 or newer."
  case "$(uname -s)" in
    Darwin) echo "  Install it with: brew install python   (or from https://www.python.org)";;
    *)      echo "  Install it with your package manager, e.g.: sudo apt install python3";;
  esac
  exit 1
fi

# --- What will scan websites: OpenSSL 3.5+ here, or Docker. SSH, DNSSEC and token
# checks need neither, so the UI starts either way.
if "$PY" pq_scan.py --check-openssl --no-docker >/dev/null 2>&1; then
  echo "Website scans: local $("$PY" pq_scan.py --check-openssl | head -1 | cut -d' ' -f2-3)"
elif command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    echo "Website scans: Docker (no local OpenSSL 3.5+ found). The first scan downloads a small image."
  else
    echo "Website scans: Docker is installed but not usable right now."
    case "$(uname -s)" in
      Darwin) echo "  Start Docker Desktop, or: brew install openssl@3";;
      *)      echo "  Start it (sudo systemctl start docker) or add yourself to the docker group, then log in again.";;
    esac
    echo "  SSH, DNSSEC and token scans work meanwhile."
  fi
else
  echo "Website scans need OpenSSL 3.5+ or Docker; neither was found."
  case "$(uname -s)" in
    Darwin) echo "  Easiest: brew install openssl@3";;
    *)      echo "  Install Docker, or OpenSSL 3.5+ from your distribution (Ubuntu 25.10+, Debian 13+, Fedora 42+ ship it).";;
  esac
  echo "  SSH, DNSSEC and token scans work meanwhile."
fi

# --- Over SSH there is no local browser: say how to reach the UI instead.
if [ -n "${SSH_CONNECTION:-}" ]; then
  PORT=8765
  prev=""
  for a in "$@"; do [ "$prev" = "--port" ] && PORT=$a; prev=$a; done
  echo "You're on SSH. On your own computer run:  ssh -L $PORT:127.0.0.1:$PORT $(whoami)@$(hostname)"
  echo "then open http://127.0.0.1:$PORT"
  set -- --no-browser "$@"
fi

exec "$PY" pq_scan.py ui "$@"
