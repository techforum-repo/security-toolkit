#!/usr/bin/env python3
"""pq-scan: find classical (quantum-vulnerable) cryptography on TLS endpoints and recommend fixes.

Only scan systems you own or are allowed to test.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlsplit

from pqscan import __version__, openssl, report, rules
from pqscan import cloud, code as code_mod, dnssec, inventory, jwks, sign, ssh, targets as targets_mod
from pqscan.evaluate import (compare_origins, evaluate, evaluate_dns, evaluate_jwks, evaluate_ssh,
                             evaluate_cloud, evaluate_code, evaluate_inventory, evaluate_signing,
                             evaluate_ssh_local)
from pqscan.tls import scan_target

DOCKER_IMAGE = "alpine:3.22"   # ships OpenSSL 3.5
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}


def parse_target(text: str, default_port: int = 443) -> tuple[str, int]:
    """host and port of a TLS target (kept for callers that only need those)."""
    t = targets_mod.parse(text)
    return t.host, t.port


ALL_LOCAL = ["ssh-local:", "truststores:", "gpg:", "signing:"]      # `all`: everything on this machine
CONFIG_FLAGS = {"profile", "fail-on", "fail-on-new", "expiry-days", "timeout", "jobs", "servername", "dnssec", "resolver",
                "cafile", "include-raw", "quiet", "no-docker", "format", "output", "baseline"}
CONFIG_BOOLS = {"dnssec", "include-raw", "quiet", "no-docker"}


def load_config(path: str) -> list[str]:
    """A scan config: `option = value` lines and target lines, # comments. Returns argv.

        profile = cnsa2
        fail-on = high
        www.example.com
        ssh://git.example.com
        code:.
    """
    opts, targets = [], []
    base = os.path.dirname(os.path.abspath(path))
    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            line = raw.split(" #")[0].strip() if not raw.lstrip().startswith("#") else ""
            if not line or line.endswith(":") and " " not in line and line[:-1] in ("targets",):
                continue
            m = re.match(r"^([a-z][a-z-]*)\s*=\s*(.*)$", line)
            if m:
                key, val = m.group(1), m.group(2).strip().strip('"\'')
                if key == "openssl":        # a config file must not choose a program to run
                    raise ValueError(f"{path}:{n}: openssl can only be set on the command line (--openssl)")
                if key not in CONFIG_FLAGS:
                    raise ValueError(f"{path}:{n}: unknown option {key!r}")
                if key in CONFIG_BOOLS:
                    if val.lower() in ("true", "yes", "1", "on"):
                        opts.append("--" + key)
                    elif val.lower() not in ("false", "no", "0", "off"):
                        raise ValueError(f"{path}:{n}: {key} must be true or false")
                    continue
                if key in ("cafile", "baseline", "output") and not os.path.isabs(val):
                    val = os.path.join(base, os.path.expanduser(val))
                opts += ["--" + key, val]
            else:
                if line.lower().startswith("pkcs11:"):  # nor a native library to load (pkcs11-tool --module runs it)
                    raise ValueError(f"{path}:{n}: pkcs11: targets can only be given on the command line")
                if line.startswith(("code:", "files:", "signing:", "ssh-local:")):     # paths relative to the config
                    kind, _, rest = line.partition(":")
                    if rest and not os.path.isabs(os.path.expanduser(rest)):
                        line = f"{kind}:{os.path.normpath(os.path.join(base, rest))}"
                targets.append(line)
    return opts + ["--"] + targets if targets else opts


def read_targets(args) -> list[str]:
    out = list(args.targets)
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            out += [ln.split("#")[0].strip() for ln in f if ln.split("#")[0].strip()]
    out = [x for t in out for x in (ALL_LOCAL if t == "all" else [t])]
    seen, uniq = set(), []
    for t in out:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def inner_args(args, targets: list[str]) -> list[str]:
    """Arguments for the copy of pq-scan that runs inside Docker: TLS targets only, JSON out.
    The host reads -f, writes -o, and does DNSSEC, SSH and token checks itself."""
    a = ["--no-docker", "--format", "json", "--profile", args.profile, "--fail-on", args.fail_on,
         "--expiry-days", str(args.expiry_days), "--timeout", str(args.timeout), "-j", str(args.jobs)]
    if args.servername:
        a += ["--servername", args.servername]
    if args.include_raw or getattr(args, "format", "") in report.NEEDS_SCAN:
        a.append("--include-raw")
    if args.save_raw:
        a += ["--save-raw", "/raw"]
    if args.cafile:
        a += ["--cafile", "/cafile.pem"]
    if args.quiet:
        a.append("--quiet")
    return a + ["--"] + targets


def run_in_docker(args, targets: list[str]) -> tuple[int, str]:
    here = os.path.dirname(os.path.abspath(__file__))
    cmd = ["docker", "run", "--rm", "-v", f"{here}:/app:ro", "-e", "PQSCAN_NO_TOTAL=1"]
    if sys.platform.startswith("linux"):
        cmd[3:3] = ["--network", "host"]           # so localhost targets mean this machine
    else:
        local = [t for t in targets if t.split("://")[-1].split("@")[-1].startswith(("localhost", "127.", "[::1]"))]
        if local:
            print("pq-scan: in Docker Desktop, localhost is the container, not this machine. To scan "
                  f"{', '.join(local)}, install OpenSSL 3.5+ (e.g. brew install openssl@3).", file=sys.stderr)
    if args.cafile:
        cmd += ["-v", f"{os.path.abspath(args.cafile)}:/cafile.pem:ro"]
    if args.save_raw:
        os.makedirs(args.save_raw, exist_ok=True)
        # apk needs root, so the container runs as root and hands the files back afterwards
        cmd += ["-v", f"{os.path.abspath(args.save_raw)}:/raw", "-e", f"PQSCAN_CHOWN={os.getuid()}:{os.getgid()}"]
    cmd += [DOCKER_IMAGE, "sh", "-c",
            "apk add -q python3 openssl >/dev/null 2>&1 || { echo 'pq-scan: apk add failed (network?)' >&2; exit 3; }; "
            "cd /app && PYTHONDONTWRITEBYTECODE=1 python3 pq_scan.py \"$@\"", "pq-scan", *inner_args(args, targets)]
    if not args.quiet:
        print(f"pq-scan: local OpenSSL has no ML-KEM; running in Docker ({DOCKER_IMAGE})", file=sys.stderr)
    p = subprocess.run(cmd, stdout=subprocess.PIPE, text=True)
    return p.returncode, p.stdout


def exit_code(results: list[dict], fail_on: str) -> int:
    """From result dicts (report.to_doc), so Docker and local results count the same."""
    if results and all(r.get("error") for r in results):
        return 2                                   # nothing could be scanned
    if fail_on == "never":
        return 0
    limit = SEVERITY_RANK[fail_on]
    hit = any(SEVERITY_RANK.get(f["severity"], 9) <= limit for r in results for f in r["findings"])
    return 1 if hit else 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["ui"]:
        from pqscan import ui
        return ui.main(argv[1:])
    ap = argparse.ArgumentParser(prog="pq-scan", description=__doc__.splitlines()[0],
                                 epilog="Web UI: python3 pq_scan.py ui")
    ap.add_argument("targets", nargs="*", help="host, host:port, URL, or a typed target like ssh://, code:, gcp: (see README); "
                                               "`all` = everything on this machine")
    ap.add_argument("-c", "--config", help="scan config: `option = value` lines and one target per line")
    ap.add_argument("--baseline", metavar="JSON", help="an earlier JSON result: report what is new and what was fixed")
    ap.add_argument("--fail-on-new", choices=["high", "medium", "low"],
                    help="with --baseline: exit 1 if a new finding is at least this severe")
    ap.add_argument("-f", "--file", help="file with one target per line (# comments allowed)")
    ap.add_argument("--format", choices=report.FORMATS, default="text")
    ap.add_argument("-o", "--output", help="write the report here instead of stdout")
    ap.add_argument("--profile", choices=["default", "cnsa2"], default="default",
                    help="cnsa2 adds the CNSA 2.0 rules (ML-KEM-1024, ML-DSA-87, AES-256)")
    ap.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="never",
                    help="exit 1 if any finding is at least this severe (for CI)")
    ap.add_argument("--expiry-days", type=int, default=30)
    ap.add_argument("--timeout", type=float, default=15.0, help="seconds per handshake")
    ap.add_argument("-j", "--jobs", type=int, default=4, help="targets scanned in parallel")
    ap.add_argument("--servername", help="SNI to send (default: the host). For scanning an origin IP.")
    ap.add_argument("--dnssec", action="store_true", help="also check DNSSEC for the zone of every host scanned")
    ap.add_argument("--resolver", help="DNS resolver for DNSSEC checks (default: this machine's resolver)")
    ap.add_argument("--cafile", help="extra trusted roots (PEM), e.g. a private CA")
    ap.add_argument("--include-raw", action="store_true", help="JSON: include every probe's parsed result")
    ap.add_argument("--save-raw", metavar="DIR", help="save every probe's raw s_client output here")
    ap.add_argument("-q", "--quiet", action="store_true", help="no progress on stderr")
    ap.add_argument("--openssl", help="path to an OpenSSL 3.5+ binary")
    ap.add_argument("--no-docker", action="store_true", help="never fall back to Docker")
    ap.add_argument("--check-openssl", action="store_true", help="show which OpenSSL would be used and exit")
    ap.add_argument("--from-json", metavar="FILE", help="re-render a saved JSON result in --format and exit")
    ap.add_argument("--list-rules", action="store_true", help="print the rule catalogue (Markdown) and exit")
    ap.add_argument("--version", action="version", version=f"pq-scan {__version__}")
    args = ap.parse_args(argv)
    if args.config:
        try:
            cfg = load_config(args.config)
        except (OSError, ValueError) as e:
            ap.error(f"config: {e}")
        # config values become defaults, so options given on the command line win; targets add up
        from_cfg = ap.parse_args(cfg)
        ap.set_defaults(**{k: v for k, v in vars(from_cfg).items() if k not in ("targets", "config")})
        args = ap.parse_args(argv)
        args.targets = from_cfg.targets + args.targets
    if args.fail_on_new and not args.baseline:
        ap.error("--fail-on-new needs --baseline")

    if args.list_rules:
        print(rules.rules_markdown())
        return 0
    if args.from_json:
        with open(args.from_json, encoding="utf-8") as f:
            doc = json.load(f)
        if args.format in report.NEEDS_SCAN and any(not r.get("scan") and not r.get("error") for r in doc.get("results", [])):
            print(f"pq-scan: {args.from_json} was saved without scan data, so the {args.format} output would be "
                  "incomplete. Save results with --include-raw (the UI and the GitHub Action do).", file=sys.stderr)
            return 2
        _write(args.output, report.render_doc(doc, args.format))
        return 0

    ossl = openssl.detect(args.openssl)
    if args.check_openssl:
        if ossl:
            print(f"{ossl.path}: {ossl.version} · ML-KEM {'yes' if ossl.has_mlkem else 'no'}")
        else:
            print("No openssl found.")
        if not (ossl and ossl.ok):
            print(f"Will use Docker ({DOCKER_IMAGE})." if shutil.which("docker") and not args.no_docker
                  else "Install OpenSSL 3.5+ or Docker.")
        return 0 if ossl and ossl.ok else 1          # 1: no local OpenSSL with ML-KEM

    targets = read_targets(args)
    if not targets:
        ap.error("give at least one target, or -f FILE")
    try:
        parsed = [targets_mod.parse(t, args.servername) for t in targets]
    except ValueError as e:
        ap.error(str(e))
    if args.dnssec:
        names = {t.host for t in parsed if t.kind == "dns"}
        for t in list(parsed):
            if t.kind == "tls" and t.servername and t.servername not in names:
                names.add(t.servername)
                parsed.append(targets_mod.parse("dns:" + t.servername))
    need_tls = any(t.kind == "tls" for t in parsed)

    use_docker = need_tls and not (ossl and ossl.ok)
    if use_docker and (args.no_docker or not shutil.which("docker")):
        sys.exit("pq-scan needs OpenSSL 3.5+ (for ML-KEM) or Docker. Try --check-openssl.")

    meta = {"openssl": ossl.version.split(" (")[0] if need_tls and not use_docker else "not needed",
            "profile": args.profile, "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}

    def one(t):
        if not args.quiet:
            print(f"pq-scan: scanning {t.label}", file=sys.stderr, flush=True)
        if t.kind in ("oidc", "jwks"):
            ev = evaluate_jwks(jwks.scan(t, args.timeout), args.profile)
        elif t.kind == "dns":
            ev = evaluate_dns(dnssec.scan(t, args.resolver, min(args.timeout, 5)), args.profile)
        elif t.kind == "ssh":
            ev = evaluate_ssh(ssh.scan_server(t, args.timeout), args.profile)
        elif t.kind in targets_mod.CLOUD_KINDS:
            ev = evaluate_cloud(cloud.scan(t, args.timeout), args.profile)
        elif t.kind in ("signing", "saml"):
            ev = evaluate_signing(sign.scan(t, args.timeout), args.profile)
        elif t.kind == "code":
            ev = evaluate_code(code_mod.scan(t, args.timeout), args.profile)
        elif t.kind in targets_mod.INVENTORY_KINDS:
            ev = evaluate_inventory(inventory.scan(t, args.timeout), args.profile)
        elif t.kind == "ssh-local":
            ev = evaluate_ssh_local(ssh.scan_local(t, args.timeout), args.profile)
        else:
            ev = evaluate(scan_target(ossl, t, args.timeout, save_raw=args.save_raw, cafile=args.cafile),
                          args.profile, args.expiry_days)
        if not args.quiet:
            print(f"pq-scan: finished {t.label}", file=sys.stderr, flush=True)
        return ev

    if not args.quiet and not os.environ.get("PQSCAN_NO_TOTAL"):
        print(f"pq-scan: total {len(parsed)}", file=sys.stderr, flush=True)
    # Without a local OpenSSL 3.5, TLS targets go to Docker; SSH, DNSSEC and token checks stay
    # here (ssh-local: must read this machine, not the container).
    docker_doc = None
    if use_docker:
        code, out = run_in_docker(args, [t.raw for t in parsed if t.kind == "tls"])
        try:
            docker_doc = json.loads(out)
        except ValueError:
            sys.exit(f"pq-scan: the Docker run failed (exit {code})")
        meta["openssl"] = docker_doc.get("openssl", "?")
    local = [t for t in parsed if not (use_docker and t.kind == "tls")]
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
        evals = list(ex.map(one, local))
    compare_origins(evals)
    # --dnssec adds one check per host; several hosts in the same zone give the same answer
    seen_zones, deduped = set(), []
    for e in evals:
        zone = getattr(e.scan, "zone", None)
        if e.scan.kind == "dns" and zone and not e.scan.error:
            if zone in seen_zones:
                continue
            seen_zones.add(zone)
        deduped.append(e)
    evals = deduped

    if args.save_raw and os.environ.get("PQSCAN_CHOWN"):
        subprocess.run(["chown", "-R", os.environ["PQSCAN_CHOWN"], args.save_raw], check=False)
    doc = report.to_doc(evals, meta, include_raw=args.include_raw or args.format in report.NEEDS_SCAN)
    if args.config:
        cfg_abs = os.path.abspath(args.config)
        doc["config"] = (os.path.relpath(cfg_abs).replace(os.sep, "/") if cfg_abs.startswith(os.getcwd() + os.sep)
                         else os.path.basename(cfg_abs))
    if docker_doc:
        tls_results, rest = iter(docker_doc["results"]), iter(doc["results"])
        # back into the order the targets were given (--dnssec additions come last either way)
        merged = [next(tls_results) if t.kind == "tls" else None for t in parsed]
        rest_list = list(rest)
        k = 0
        for i, r in enumerate(merged):
            if r is None:
                merged[i] = rest_list[k] if k < len(rest_list) else None
                k += 1
        merged = [r for r in merged if r is not None] + rest_list[k:]
        doc["results"], doc["summary"] = merged, report.summary(merged)
    rc = exit_code(doc["results"], args.fail_on)
    if args.baseline:
        try:
            with open(args.baseline, encoding="utf-8") as f:
                changes = report.compare(doc, json.load(f))
        except FileNotFoundError:
            changes = None
            if not args.quiet:
                print(f"pq-scan: no baseline at {args.baseline} yet (first run); nothing to compare", file=sys.stderr)
        except report.BaselineError as e:
            sys.exit(f"pq-scan: {args.baseline}: {e}")
        except ValueError:
            sys.exit(f"pq-scan: {args.baseline} is not a pq-scan JSON result")
        if changes and args.fail_on_new and rc != 2:
            limit = SEVERITY_RANK[args.fail_on_new]
            if any(SEVERITY_RANK[x["severity"]] <= limit for x in changes["new"]):
                rc = 1
    _write(args.output, report.render_doc(doc, args.format))
    return rc


def _write(path: str | None, text: str) -> None:
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    sys.exit(main())
