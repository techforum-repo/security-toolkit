"""Local web UI: start scans per category, follow progress, browse results.

    python3 pq_scan.py ui [--port 8765] [--no-browser]

Listens on 127.0.0.1 only. Each scan runs the pq-scan CLI as a subprocess (so the Docker
fallback works the same as on the command line) and is stored under reports/runs/<id>/.
Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import webbrowser
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import __version__, openssl, report
from .rules import RULES

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL_DIR = os.path.dirname(HERE)
CLI = os.path.join(TOOL_DIR, "pq_scan.py")
INDEX = os.path.join(HERE, "ui_static", "index.html")
MAX_TARGETS = 200
MAX_PARALLEL_RUNS = 2

# One category per phase. `available` flips to True as each phase is built.
CATEGORIES = [
    {"id": "tls", "phase": 1, "available": True, "name": "Websites (TLS)",
     "summary": "HTTPS sites and any TLS port: post-quantum key exchange, certificates, old protocols and ciphers.",
     "placeholder": "www.example.com\nhttps://shop.example.com/\napi.example.com:8443"},
    {"id": "endpoints", "phase": 2, "available": True, "name": "Mail and other servers",
     "summary": "Mail and directory servers (STARTTLS), the origin behind a CDN, login token signing keys (OIDC/JWKS) and DNSSEC. "
                "HTTP/3, dual certificates and client certificates are checked on every TLS target.",
     "placeholder": "smtp://mail.example.com\nimaps://mail.example.com\nldap://directory.example.com\n"
                    "www.example.com@203.0.113.10     # origin behind the CDN (scan www.example.com too)\n"
                    "oidc:https://login.example.com\njwks:https://api.example.com/.well-known/jwks.json\ndns:example.com"},
    {"id": "ssh", "phase": 3, "available": True, "name": "SSH",
     "summary": "SSH servers' key exchange, host keys, ciphers and MACs (read before any login, no credentials), "
                "and this machine's SSH keys, authorized_keys and SSH configs.",
     "placeholder": "ssh://git.example.com\nssh://bastion.example.com:2222\n"
                    "ssh-local:                      # this machine: ~/.ssh and /etc/ssh\nssh-local:/path/to/keys"},
    {"id": "files", "phase": 4, "available": True, "name": "Files and keystores",
     "summary": "Certificate and key files, Java and PKCS#12 keystores, trust stores, PGP keys, Kubernetes TLS secrets "
                "and cert-manager, and what's inside container images. Nothing is decrypted.",
     "placeholder": "files:~/projects/my-app            # a folder (recursive) or one file\nfiles:/etc/ssl\n"
                    "truststores:                       # OS, Java, Python and Firefox trust stores\n"
                    "gpg:                               # your GnuPG keyring\n"
                    "k8s:                               # current kubectl context (or k8s:CONTEXT)\nimage:nginx:1.27"},
    {"id": "code", "phase": 5, "available": True, "name": "Code and config",
     "summary": "A repository in one pass: crypto calls in Java, Python, Go, JS/TS, C#, C/C++, Rust and PHP; committed keys "
                "(also in git history); runtime versions from Dockerfiles and build files; web server, proxy, OpenSSL, Java, "
                "cloud TLS policy and VPN settings.",
     "placeholder": "code:~/projects/my-app\ncode:~/projects/infrastructure     # Terraform, Helm, nginx, VPN configs"},
    {"id": "cloud", "phase": 6, "available": True, "name": "Cloud and signing",
     "summary": "AWS, Azure and Google Cloud KMS keys, managed certificates, live load balancer TLS policies and secrets "
                "managers (read-only, through your existing CLI login); HSM tokens; signed JARs, APKs, Windows and EFI "
                "binaries, PDFs, S/MIME, SAML metadata, cosign and Sigstore; package repository keys.",
     "placeholder": "gcp:my-project                     # gcloud login\naws:eu-west-1,us-east-1            # aws login; aws:all for every region\n"
                    "azure:                             # az login, current subscription\n"
                    "pkcs11:/usr/lib/softhsm/libsofthsm2.so\n"
                    "signing:~/releases                 # signed artifacts and signing certificates\n"
                    "signing:                           # this machine's package repository keys\n"
                    "saml:https://idp.example.com/metadata"},
]
CAT_BY_ID = {c["id"]: c for c in CATEGORIES}


def rule_dicts() -> list[dict]:
    return [{"id": r.id, "phase": r.phase, "severity": r.severity, "area": r.area, "title": r.title,
             "detect": r.detect, "why": r.why, "fix": r.fix, "profile": r.profile} for r in RULES]


# ---------------------------------------------------------------- runs

class Runs:
    """Scan runs on disk: reports/runs/<id>/{meta.json,result.json,log.txt}."""

    def __init__(self, root: str):
        self.root = root
        os.makedirs(root, mode=0o700, exist_ok=True)
        try:
            os.chmod(root, 0o700)       # saved reports name your hosts and findings: keep them to this user
        except OSError:
            pass
        self.lock = threading.Lock()
        self.slots = threading.Semaphore(MAX_PARALLEL_RUNS)
        self._recover()

    def _recover(self) -> None:
        """Runs that were still going when the UI stopped can't be resumed."""
        for rid in os.listdir(self.root):
            m = self.meta(rid)
            if m and m["status"] in ("queued", "running"):
                m.update(status="failed", error="the UI stopped before this scan finished")
                self._write_meta(rid, m)

    def path(self, rid: str, name: str = "") -> str:
        if not re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{4}", rid):
            raise KeyError(rid)
        return os.path.join(self.root, rid, name)

    def meta(self, rid: str) -> dict | None:
        try:
            with open(self.path(rid, "meta.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError, KeyError):
            return None

    def _write_meta(self, rid: str, m: dict) -> None:
        tmp = self.path(rid, "meta.json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(m, f, indent=2)
        os.replace(tmp, self.path(rid, "meta.json"))

    def list(self) -> list[dict]:
        out = [m for m in (self.meta(r) for r in os.listdir(self.root)) if m]
        return sorted(out, key=lambda m: m["id"], reverse=True)

    def result(self, rid: str) -> dict | None:
        try:
            with open(self.path(rid, "result.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError, KeyError):
            return None

    def log(self, rid: str) -> str:
        try:
            with open(self.path(rid, "log.txt"), encoding="utf-8") as f:
                return f.read()[-8000:]
        except (OSError, KeyError):
            return ""

    def delete(self, rid: str) -> bool:
        m = self.meta(rid)
        if not m or m["status"] in ("queued", "running"):
            return False
        shutil.rmtree(os.path.dirname(self.path(rid, "meta.json")), ignore_errors=True)
        return True

    def start(self, category: str, targets: list[str], options: dict, secret_env: dict | None = None) -> dict:
        """secret_env (the keystore password) goes to the scan's environment only: never to meta.json."""
        now = datetime.now(timezone.utc)
        rid = now.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(2)
        os.makedirs(self.path(rid), mode=0o700)
        m = {"id": rid, "category": category, "targets": targets, "options": options,
             "status": "queued", "started": now.isoformat(timespec="seconds"), "finished": None,
             "progress": 0, "total": len(targets), "exit_code": None, "error": None,
             "summary": None, "worst": None}
        self._write_meta(rid, m)
        threading.Thread(target=self._run, args=(rid, dict(secret_env or {})), daemon=True).start()
        return m

    def _command(self, m: dict) -> list[str]:
        o = m["options"]
        cmd = [sys.executable, CLI, "--format", "json", "--include-raw",
               "-o", self.path(m["id"], "result.json"),
               "--profile", o.get("profile", "default"),
               "--timeout", str(o.get("timeout", 15)), "--expiry-days", str(o.get("expiry_days", 30))]
        if o.get("cafile"):
            cmd += ["--cafile", o["cafile"]]
        if o.get("servername"):
            cmd += ["--servername", o["servername"]]
        if o.get("dnssec"):
            cmd.append("--dnssec")
        if o.get("resolver"):
            cmd += ["--resolver", o["resolver"]]
        return cmd + ["--"] + m["targets"]

    def _run(self, rid: str, secret_env: dict | None = None) -> None:
        with self.slots:
            m = self.meta(rid)
            m["status"] = "running"
            self._write_meta(rid, m)
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **(secret_env or {}))
            with open(self.path(rid, "log.txt"), "w", encoding="utf-8") as log:
                try:
                    p = subprocess.Popen(self._command(m), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                         text=True, cwd=TOOL_DIR, env=env)
                except OSError as e:
                    m.update(status="failed", error=str(e))
                    self._write_meta(rid, m)
                    return
                for line in p.stderr:
                    log.write(line)
                    log.flush()
                    if line.startswith("pq-scan: total "):
                        with self.lock:
                            m["total"] = int(line.split()[-1])
                            self._write_meta(rid, m)
                    elif line.startswith("pq-scan: finished "):
                        with self.lock:
                            m["progress"] += 1
                            self._write_meta(rid, m)
                code = p.wait()
            res = self.result(rid)
            m["exit_code"] = code
            m["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            if res is None:
                tail = self.log(rid).strip().splitlines()
                m.update(status="failed", error=tail[-1] if tail else f"scan exited with code {code}")
            else:
                worsts = {r["verdict"]["worst"] for r in res["results"]}
                m.update(status="done", progress=m["total"], summary=res["summary"],
                         worst=next((s for s in ("high", "medium", "low", "pass", "none", "not scanned") if s in worsts), None))
            self._write_meta(rid, m)


# ---------------------------------------------------------------- validation

TARGET_RE = re.compile(r"^[A-Za-z0-9.\-_:\[\]/@%?=&~+,]+$")
RESOLVER_RE = re.compile(r"^(\[[0-9a-fA-F:]+\](:\d+)?|[0-9a-fA-F:.]+)$")
NAME_RE = re.compile(r"^[A-Za-z0-9.\-]{1,253}$")


def parse_targets(raw) -> list[str]:
    lines = raw.splitlines() if isinstance(raw, str) else list(raw or [])
    out = []
    for ln in lines:
        t = str(ln).split("#")[0].strip()
        if not t:
            continue
        if t.startswith("-") or not TARGET_RE.match(t) or len(t) > 300:
            raise ValueError(f"not a valid target: {t[:80]}")
        if t not in out:
            out.append(t)
    if not out:
        raise ValueError("enter at least one target")
    if len(out) > MAX_TARGETS:
        raise ValueError(f"at most {MAX_TARGETS} targets per scan")
    return out


def keystore_env(pw) -> dict:
    if pw in (None, ""):
        return {}
    if not isinstance(pw, str) or len(pw) > 256 or "\x00" in pw:
        raise ValueError("keystore password: up to 256 characters")
    from .inventory import PASS_ENV
    return {PASS_ENV: pw}


def parse_options(o: dict) -> dict:
    o = o or {}
    out = {"profile": o.get("profile") or "default"}
    if out["profile"] not in ("default", "cnsa2"):
        raise ValueError("profile must be default or cnsa2")
    try:
        out["timeout"] = min(max(float(o.get("timeout") or 15), 2), 60)
        out["expiry_days"] = min(max(int(o.get("expiry_days") or 30), 1), 365)
    except (TypeError, ValueError):
        raise ValueError("timeout and expiry days must be numbers")
    if o.get("cafile"):
        path = os.path.expanduser(str(o["cafile"]).strip())
        if not os.path.isfile(path):
            raise ValueError(f"CA file not found: {path}")
        out["cafile"] = os.path.abspath(path)
    out["dnssec"] = bool(o.get("dnssec"))
    if o.get("resolver"):
        r = str(o["resolver"]).strip()
        if not RESOLVER_RE.match(r):
            raise ValueError("resolver must be an IP address, optionally with :port")
        out["resolver"] = r
    if o.get("servername"):
        if not NAME_RE.match(str(o["servername"]).strip()):
            raise ValueError("servername must be a host name")
        out["servername"] = str(o["servername"]).strip()
    return out


# ---------------------------------------------------------------- HTTP

def make_handler(runs: Runs, token: str, port: int):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    with open(INDEX, encoding="utf-8") as f:
        page = f.read().replace("__PQSCAN_VERSION__", __version__)      # no token: anyone local can GET /

    class Handler(BaseHTTPRequestHandler):
        server_version = "pq-scan-ui"

        def log_message(self, fmt, *args):      # quiet
            pass

        # -- helpers
        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code: int = 200) -> None:
            self._send(code, json.dumps(obj, default=str).encode(), "application/json")

        def _error(self, code: int, msg: str) -> None:
            self._json({"error": msg}, code)

        def _host_ok(self) -> bool:
            return self.headers.get("Host", "") in allowed_hosts      # blocks DNS rebinding

        def _read_ok(self) -> bool:
            """Saved runs need the token too (header, or ?token= on download links): other local
            users can reach 127.0.0.1."""
            q = parse_qs(urlsplit(self.path).query).get("token", [""])[0]
            return secrets.compare_digest(self.headers.get("X-PQScan-Token", "") or q, token)

        def _write_ok(self) -> bool:
            origin = self.headers.get("Origin")
            if origin and urlsplit(origin).netloc not in allowed_hosts:
                return False
            return secrets.compare_digest(self.headers.get("X-PQScan-Token", ""), token)

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 200_000:
                raise ValueError("request too large")
            return json.loads(self.rfile.read(n) or b"{}")

        # -- routes
        def do_GET(self):
            if not self._host_ok():
                return self._error(HTTPStatus.FORBIDDEN, "bad host")
            u = urlsplit(self.path)
            parts = [p for p in u.path.split("/") if p]
            if u.path in ("/", "/index.html"):
                return self._send(200, page.encode(), "text/html; charset=utf-8")
            if parts == ["api", "status"]:
                o = openssl.detect()
                return self._json({"version": __version__,
                                   "openssl": o and {"path": o.path, "version": o.version, "mlkem": o.has_mlkem},
                                   "docker": bool(shutil.which("docker")),
                                   "mode": "local" if o and o.ok else ("docker" if shutil.which("docker") else "unavailable")})
            if parts == ["api", "categories"]:
                return self._json({"categories": CATEGORIES, "rules": rule_dicts()})
            if parts[:2] == ["api", "runs"] and not self._read_ok():
                return self._error(HTTPStatus.FORBIDDEN, "bad token")
            if parts == ["api", "runs"]:
                return self._json({"runs": runs.list()})
            if len(parts) >= 3 and parts[:2] == ["api", "runs"]:
                rid = parts[2]
                m = runs.meta(rid) if re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{4}", rid) else None
                if not m:
                    return self._error(404, "no such run")
                if len(parts) == 3:
                    return self._json({"meta": m, "result": runs.result(rid), "log": runs.log(rid)})
                if parts[3] == "download":
                    fmt = parse_qs(u.query).get("format", ["json"])[0]
                    res = runs.result(rid)
                    if res is None or fmt not in report.FORMATS:
                        return self._error(404, "no result")
                    ext = {"json": "json", "markdown": "md", "text": "txt", "cbom": "cdx.json", "sarif": "sarif"}[fmt]
                    ctype = {"json": "application/json", "markdown": "text/markdown", "text": "text/plain",
                             "cbom": "application/vnd.cyclonedx+json", "sarif": "application/sarif+json"}[fmt]
                    body = report.render_doc(res, fmt).encode()
                    return self._send(200, body, ctype + "; charset=utf-8",
                                      {"Content-Disposition": f'attachment; filename="pq-scan-{rid}.{ext}"'})
            return self._error(404, "not found")

        def do_POST(self):
            if not (self._host_ok() and self._write_ok()):
                return self._error(HTTPStatus.FORBIDDEN, "forbidden")
            if self.path != "/api/scan":
                return self._error(404, "not found")
            try:
                body = self._body()
                cat = CAT_BY_ID.get(body.get("category"))
                if not cat or not cat["available"]:
                    raise ValueError("this category isn't available yet")
                m = runs.start(cat["id"], parse_targets(body.get("targets")), parse_options(body.get("options")),
                               keystore_env((body.get("options") or {}).get("keystore_pass")))
            except ValueError as e:
                return self._error(400, str(e))
            return self._json({"meta": m}, 201)

        def do_DELETE(self):
            if not (self._host_ok() and self._write_ok()):
                return self._error(HTTPStatus.FORBIDDEN, "forbidden")
            parts = [p for p in self.path.split("/") if p]
            if len(parts) == 3 and parts[:2] == ["api", "runs"] and runs.delete(parts[2]):
                return self._json({"deleted": parts[2]})
            return self._error(400, "can't delete this run")

    return Handler


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="pq-scan ui", description="Local web UI for pq-scan")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--runs-dir", default=os.path.join(TOOL_DIR, "reports", "runs"),
                    help="where scan runs are kept (default: pq-scan/reports/runs)")
    ap.add_argument("--no-browser", action="store_true", help="don't open a browser")
    args = ap.parse_args(argv)

    runs = Runs(args.runs_dir)
    token = secrets.token_urlsafe(24)
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(runs, token, args.port))
    except OSError as e:
        print(f"pq-scan ui: can't listen on 127.0.0.1:{args.port} ({e}). Try --port.", file=sys.stderr)
        return 1
    # the token travels in the fragment, which the browser keeps to itself; the page stores it per origin
    url = f"http://127.0.0.1:{args.port}/#token={token}"
    print(f"pq-scan ui {__version__}: {url}  (Ctrl+C to stop; runs in {args.runs_dir})", flush=True)
    if not args.no_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0
