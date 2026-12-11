"""SSH: servers' algorithm offers (no login), and this machine's keys and configs.

Server scan: exchange version banners, read the server's KEXINIT (sent in the clear before any
key exchange), disconnect. If ssh-keyscan is installed, it also fetches the host keys for their
sizes. Local scan: key files (types, sizes, whether a passphrase protects them), authorized_keys,
ssh_config/sshd_config overrides, and the client's effective settings from `ssh -G`.
Private key material is never printed or stored: only the public part and the cipher name are read.
"""
from __future__ import annotations

import base64
import glob
import os
import re
import shutil
import socket
import struct
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import __version__

MAX_FILE = 1_000_000


# ---------------------------------------------------------------- wire-format helpers

def _string(buf: bytes, i: int) -> tuple[bytes, int]:
    n = struct.unpack(">I", buf[i:i + 4])[0]
    if n > len(buf) - i - 4:
        raise ValueError("truncated string")
    return buf[i + 4:i + 4 + n], i + 4 + n


def _mpint_bits(b: bytes) -> int:
    b = b.lstrip(b"\x00")
    return (len(b) - 1) * 8 + b[0].bit_length() if b else 0


@dataclass
class SshKey:
    source: str = ""             # file or "host key"
    type: str = ""               # ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256, sk-ssh-ed25519@openssh.com ...
    label: str = ""              # "Ed25519", "RSA 3072", "ECDSA P-256"
    bits: int | None = None
    comment: str = ""
    private: bool = False
    encrypted: bool | None = None   # private keys: protected by a passphrase?
    role: str = ""               # identity | authorized | host


def describe_blob(blob: bytes) -> tuple[str, str, int | None]:
    """(type, label, bits) from an SSH public key blob."""
    ktype, i = _string(blob, 0)
    t = ktype.decode("ascii", "replace")
    if t == "ssh-rsa":
        _, i = _string(blob, i)                          # e
        n, _ = _string(blob, i)
        bits = _mpint_bits(n)
        return t, f"RSA {bits}", bits
    if t == "ssh-dss":
        p, _ = _string(blob, i)
        bits = _mpint_bits(p)
        return t, f"DSA {bits}", bits
    if t.startswith("ecdsa-sha2-") or t.startswith("sk-ecdsa-sha2-"):
        curve = t.split("-")[-1].split("@")[0].replace("nistp", "P-")
        return t, ("FIDO " if t.startswith("sk-") else "") + f"ECDSA {curve}", None
    if t in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        return t, ("FIDO " if t.startswith("sk-") else "") + "Ed25519", None
    if "mldsa" in t or "ml-dsa" in t:
        return t, t, None
    return t, t, None


def parse_pub_line(line: str) -> tuple[str, bytes, str] | None:
    """'[options] type base64 [comment]' -> (type, blob, comment)."""
    parts = line.strip().split()
    for k in range(len(parts) - 1):
        if re.match(r"^(ssh-|ecdsa-|sk-)", parts[k]):
            try:
                blob = base64.b64decode(parts[k + 1], validate=True)
            except ValueError:
                return None
            return parts[k], blob, " ".join(parts[k + 2:])
    return None


def parse_private(text: str) -> tuple[bytes | None, bool | None, str]:
    """(public blob or None, encrypted?, format) for a private key file."""
    if "BEGIN OPENSSH PRIVATE KEY" in text:
        body = "".join(ln for ln in text.splitlines() if ln and not ln.startswith("-----"))
        raw = base64.b64decode(body)
        if not raw.startswith(b"openssh-key-v1\x00"):
            return None, None, "openssh"
        i = len(b"openssh-key-v1\x00")
        cipher, i = _string(raw, i)
        _, i = _string(raw, i)                           # kdfname
        _, i = _string(raw, i)                           # kdfoptions
        i += 4                                           # number of keys
        pub, _ = _string(raw, i)
        return pub, cipher != b"none", "openssh"
    m = re.search(r"-----BEGIN (RSA |EC |DSA |ENCRYPTED |)PRIVATE KEY-----", text)
    if not m:
        return None, None, ""
    encrypted = m.group(1) == "ENCRYPTED " or "Proc-Type: 4,ENCRYPTED" in text
    return None, encrypted, (m.group(1).strip() or "PKCS#8").lower()


# ---------------------------------------------------------------- server scan

@dataclass
class SshServerScan:
    target: str
    host: str
    port: int
    kind: str = "ssh"
    banner: str = ""
    kex: list[str] = field(default_factory=list)
    host_key_algs: list[str] = field(default_factory=list)
    ciphers: list[str] = field(default_factory=list)
    macs: list[str] = field(default_factory=list)
    compression: list[str] = field(default_factory=list)
    host_keys: list[SshKey] = field(default_factory=list)   # from ssh-keyscan, if available
    error: str | None = None
    error_detail: str | None = None
    scanned_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def read_kexinit(host: str, port: int, timeout: float) -> tuple[str, list[list[str]], str]:
    """(banner, the ten KEXINIT name-lists, the address that answered)."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        addr = s.getpeername()[0]
        f = s.makefile("rb")
        banner, first = "", None
        for _ in range(20):                              # servers may send other lines first
            try:
                ln = f.readline(256)
            except (socket.timeout, TimeoutError):
                if first is None:
                    raise
                raise ValueError(f"no SSH banner; it sent {first!r}") from None
            if not ln:
                raise ConnectionError("closed before the SSH banner")
            if ln.startswith(b"SSH-"):
                banner = ln.decode("ascii", "replace").strip()
                break
            if first is None:
                first = ln.decode("ascii", "replace").strip()[:60]
                s.settimeout(min(timeout, 3))            # something else is talking: don't wait long
        else:
            raise ValueError("no SSH banner")
        s.settimeout(timeout)
        s.sendall(f"SSH-2.0-pq-scan_{__version__}\r\n".encode())
        hdr = f.read(5)
        if len(hdr) < 5:
            raise ConnectionError("closed before KEXINIT")
        length, pad = struct.unpack(">IB", hdr)
        if not 16 < length < 65536:
            raise ValueError("bad packet length")
        payload = f.read(length - 1)[:length - 1 - pad]
        if not payload or payload[0] != 20:
            raise ValueError("first packet is not KEXINIT")
        i, lists = 17, []                                # message type + 16-byte cookie
        for _ in range(10):
            raw, i = _string(payload, i)
            lists.append([x for x in raw.decode("ascii", "replace").split(",") if x])
        return banner, lists, addr


def keyscan(host: str, port: int, timeout: float) -> list[SshKey]:
    exe = shutil.which("ssh-keyscan")
    if not exe:
        return []
    # OpenSSH 10 removed DSA and rejects "-t dsa"; older keyscans can still fetch DSA host keys
    for types in ("rsa,ecdsa,ed25519,dsa", "rsa,ecdsa,ed25519"):
        try:
            p = subprocess.run([exe, "-T", str(int(timeout)), "-p", str(port), "-t", types, host],
                               capture_output=True, text=True, timeout=timeout * 4 + 5)
        except (OSError, subprocess.TimeoutExpired):
            return []
        if "unknown key type" not in p.stderr.lower():
            break
    keys = []
    for ln in p.stdout.splitlines():
        if ln.startswith("#"):
            continue
        parsed = parse_pub_line(ln)
        if parsed:
            t, label, bits = describe_blob(parsed[1])
            keys.append(SshKey(source="host key", type=t, label=label, bits=bits, role="host"))
    return keys


def scan_server(t, timeout: float = 15.0) -> SshServerScan:
    res = SshServerScan(target=t.label, host=t.host, port=t.port,
                        scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    try:
        res.banner, lists, addr = read_kexinit(t.host, t.port, timeout)
        res.kex, res.host_key_algs, res.ciphers, _, res.macs, _, res.compression = lists[:7]
    except socket.gaierror as e:
        res.error, res.error_detail = "dns", f"{t.host}: {e}"
        return res
    except (socket.timeout, TimeoutError):
        res.error, res.error_detail = "timeout", f"{t.host}:{t.port}: timed out"
        return res
    except (ConnectionError, OSError) as e:
        res.error, res.error_detail = "connect", f"{t.host}:{t.port}: {e}"
        return res
    except (ValueError, struct.error) as e:
        res.error, res.error_detail = "unexpected", f"{t.host}:{t.port}: not an SSH server ({e})"
        return res
    # the address that answered: ssh-keyscan doesn't fall back from ::1 to 127.0.0.1 as Python does
    res.host_keys = keyscan(addr, t.port, min(timeout, 10))
    return res


# ---------------------------------------------------------------- local scan

@dataclass
class ConfigSetting:
    file: str
    line: int
    key: str                     # kexalgorithms, ciphers, macs, hostkeyalgorithms, pubkeyacceptedalgorithms
    value: str


@dataclass
class SshLocalScan:
    target: str
    path: str
    kind: str = "ssh-local"
    client_version: str = ""
    effective_kex: list[str] = field(default_factory=list)       # from ssh -G
    effective_ciphers: list[str] = field(default_factory=list)
    effective_macs: list[str] = field(default_factory=list)
    keys: list[SshKey] = field(default_factory=list)
    settings: list[ConfigSetting] = field(default_factory=list)
    files_read: list[str] = field(default_factory=list)
    error: str | None = None
    error_detail: str | None = None
    scanned_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


CONFIG_KEYS = ("kexalgorithms", "ciphers", "macs", "hostkeyalgorithms", "pubkeyacceptedalgorithms")


def _read(path: str) -> str | None:
    try:
        if os.path.getsize(path) > MAX_FILE:
            return None
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


_RUNS_COMMANDS = re.compile(r"^\s*(match\b.*\bexec\b|include\b)", re.I | re.M)


def _runs_commands(text: str) -> bool:
    """True if an ssh_config could run a command when parsed (Match exec, or an Include that might)."""
    return bool(_RUNS_COMMANDS.search(text))


def _config_files(paths: list[str]) -> list[str]:
    out = []
    for p in paths:
        if os.path.isfile(p):
            out.append(p)
        d = p + ".d"
        if os.path.isdir(d):
            out += sorted(glob.glob(os.path.join(d, "*.conf")))
    return out


def scan_local(t, timeout: float = 15.0) -> SshLocalScan:
    """t.host is the directory to scan, or "" for ~/.ssh plus /etc/ssh."""
    default = not t.host
    d = os.path.expanduser(t.host or "~/.ssh")
    res = SshLocalScan(target=t.label, path=d, scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    if not os.path.isdir(d):
        res.error, res.error_detail = "unexpected", f"{d}: not a directory"
        return res

    # keys
    for name in sorted(os.listdir(d)):
        path = os.path.join(d, name)
        if not os.path.isfile(path) or name in ("known_hosts", "known_hosts.old", "config"):
            continue
        text = _read(path)
        if text is None:
            continue
        if name.startswith("authorized_keys"):
            res.files_read.append(path)
            for ln in text.splitlines():
                parsed = None if ln.lstrip().startswith("#") else parse_pub_line(ln)
                if parsed:
                    kt, label, bits = describe_blob(parsed[1])
                    res.keys.append(SshKey(path, kt, label, bits, parsed[2], role="authorized"))
            continue
        if "PRIVATE KEY-----" in text:
            res.files_read.append(path)
            try:
                blob, encrypted, _ = parse_private(text)
            except (ValueError, struct.error):
                continue
            if blob is None and os.path.isfile(path + ".pub"):
                parsed = parse_pub_line(_read(path + ".pub") or "")
                blob = parsed[1] if parsed else None
            kt, label, bits = describe_blob(blob) if blob else ("unknown", "unknown", None)
            res.keys.append(SshKey(path, kt, label, bits, private=True, encrypted=encrypted, role="identity"))
        elif name.endswith(".pub") and not os.path.isfile(path[:-4]):
            parsed = parse_pub_line(text)                # a public key without its private half
            if parsed:
                res.files_read.append(path)
                kt, label, bits = describe_blob(parsed[1])
                res.keys.append(SshKey(path, kt, label, bits, parsed[2], role="identity"))

    # configs
    files = [os.path.join(d, "config"), os.path.join(d, "sshd_config"), os.path.join(d, "ssh_config")]
    if default:
        files += ["/etc/ssh/ssh_config", "/etc/ssh/sshd_config"]
    for path in _config_files(files):
        text = _read(path)
        if text is None:
            continue
        res.files_read.append(path)
        for n, ln in enumerate(text.splitlines(), 1):
            parts = ln.split("#", 1)[0].strip().replace("=", " ", 1).split(None, 1)
            if len(parts) == 2 and parts[0].lower() in CONFIG_KEYS:
                res.settings.append(ConfigSetting(path, n, parts[0].lower(), parts[1].strip()))

    # the client's effective settings
    exe = shutil.which("ssh")
    if exe:
        try:
            res.client_version = subprocess.run([exe, "-V"], capture_output=True, text=True, timeout=5).stderr.strip()
            cmd = [exe, "-G"]
            if not default:
                cfg = os.path.join(d, "config")
                if os.path.isfile(cfg):
                    # `Match exec` runs a command while ssh parses the file, even with -G: never for a scanned folder.
                    # A file we couldn't read (too large, unreadable) is one we couldn't check, so ssh doesn't get it.
                    text = _read(cfg)
                    if text is None or _runs_commands(text):
                        raise OSError("config runs commands, or could not be checked")
                cmd += ["-F", cfg if os.path.isfile(cfg) else os.devnull]
            out = subprocess.run(cmd + ["pq-scan.invalid"], capture_output=True, text=True, timeout=timeout,
                                 stdin=subprocess.DEVNULL).stdout
            for ln in out.splitlines():
                k, _, v = ln.partition(" ")
                if k == "kexalgorithms":
                    res.effective_kex = v.split(",")
                elif k == "ciphers":
                    res.effective_ciphers = v.split(",")
                elif k == "macs":
                    res.effective_macs = v.split(",")
        except (OSError, subprocess.TimeoutExpired):
            pass
    return res
