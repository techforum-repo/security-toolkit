"""Find an OpenSSL 3.5+ binary and run s_client."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass

MIN_VERSION = (3, 5)


@dataclass
class OpenSSL:
    path: str
    version: str
    has_mlkem: bool

    @property
    def ok(self) -> bool:
        return self.has_mlkem


# Where OpenSSL 3.5+ often lives when the `openssl` on PATH is older: macOS ships LibreSSL as
# /usr/bin/openssl, and Homebrew's openssl@3 is keg-only (not on PATH).
CANDIDATES = (
    "/opt/homebrew/opt/openssl@3/bin/openssl",      # Homebrew, Apple silicon
    "/usr/local/opt/openssl@3/bin/openssl",         # Homebrew, Intel
    "/home/linuxbrew/.linuxbrew/opt/openssl@3/bin/openssl",
    "/opt/local/bin/openssl",                       # MacPorts
    "/usr/local/ssl/bin/openssl",                   # built from source
    "/usr/local/bin/openssl",
)


def detect(path: str | None = None) -> OpenSSL | None:
    """The OpenSSL at `path`; without one, the first with ML-KEM among PATH and CANDIDATES,
    else the one on PATH (reported as too old). None if there is no openssl at all."""
    if path:
        return _probe(path)
    first = None
    seen = set()
    for exe in (shutil.which("openssl"), *CANDIDATES):
        if not exe or exe in seen or not os.access(exe, os.X_OK):
            continue
        seen.add(exe)
        o = _probe(exe)
        if o and o.ok:
            return o
        first = first or o
    return first


def _probe(exe: str) -> OpenSSL | None:
    try:
        ver = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=10).stdout.strip()
        kems = subprocess.run([exe, "list", "-kem-algorithms"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"OpenSSL (\d+)\.(\d+)", ver)
    new_enough = bool(m) and (int(m.group(1)), int(m.group(2))) >= MIN_VERSION
    return OpenSSL(exe, ver, new_enough and "MLKEM768" in kems)


def s_client(ossl: OpenSSL, host: str, port: int, servername: str | None, args: list[str],
             timeout: float = 15.0, starttls: str | None = None, cafile: str | None = None) -> str:
    """One handshake; returns combined stdout and stderr. Closing stdin ends the session."""
    cmd = [ossl.path, "s_client", "-connect", f"{host}:{port}"]
    if servername:
        cmd += ["-servername", servername]
    if starttls:
        cmd += ["-starttls", starttls]
    if cafile:
        cmd += ["-CAfile", cafile]
    cmd += args
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "pq-scan: timeout"
    return (p.stdout + p.stderr).decode("utf-8", "replace")


def which_any() -> str | None:
    """Any openssl, old or new: enough for PKCS#12 -info (phase 4)."""
    o = detect()
    return o.path if o else None
