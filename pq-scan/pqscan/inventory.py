"""Phase 4: certificates, keys, keystores, trust stores, PGP keys, Kubernetes and container images.

Targets:
    files:PATH          a file or a folder (recursive)
    truststores:        the OS, Java, Python and Firefox/NSS trust stores on this machine
    gpg: / gpg:HOMEDIR  the GnuPG keyring
    k8s: / k8s:CONTEXT  TLS secrets, mesh CAs and cert-manager objects, through kubectl
    image:REF           a container image's files and its OpenSSL version, through docker

Nothing is decrypted. Key types come from the unencrypted parts (public halves, certificates,
PKCS#8 algorithm identifiers); PKCS#12 files are described with `openssl pkcs12 -info -nokeys`
and a password from $PQSCAN_KEYSTORE_PASS, never from the command line.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import struct
import subprocess
import sys
import tarfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import classify as C
from . import openssl as openssl_mod
from . import ssh, x509

PASS_ENV = "PQSCAN_KEYSTORE_PASS"
DEFAULT_PASSWORDS = ("", "changeit", "changeme", "password")      # tried when none is given
MAX_TEXT = 1_000_000
MAX_BINARY = 10_000_000
MAX_FILES = 300_000
BUNDLE_MIN = 10                           # a PEM file with this many CA certificates is a trust bundle
SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".tox", ".mypy_cache", ".cache"}
SKIP_ROOTS = ("/proc", "/sys", "/dev", "/run")
BINARY_EXTS = {".der", ".cer", ".crt", ".p12", ".pfx", ".jks", ".jceks", ".keystore", ".ks", ".bks",
               ".truststore", ".p7b", ".p7c", ".key", ".gpg", ".pgp", ".kbx"}
SKIP_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".pdf", ".zip", ".gz", ".tgz", ".xz", ".bz2",
             ".7z", ".jar", ".war", ".class", ".pyc", ".so", ".dylib", ".dll", ".exe", ".o", ".a", ".woff",
             ".woff2", ".ttf", ".mp3", ".mp4", ".mov", ".webp", ".iso", ".img", ".db", ".sqlite"}
NOW = lambda: datetime.now(timezone.utc)


@dataclass
class Item:
    path: str
    what: str                     # certificate | CA certificate | private key | public key | CSR | PGP key | ...
    label: str
    category: str
    subject: str = ""
    issuer: str = ""
    sig_alg: str = ""
    not_after: str = ""
    expired: bool = False
    is_ca: bool = False
    self_signed: bool = False
    encrypted: bool | None = None
    open_perms: bool = False
    container: str = ""           # pem, der, pkcs12, jks, jceks, pkcs7, openssh, k8s, pgp, gpg, cert-manager, image-lib
    note: str = ""
    public_root: bool = False     # a copy of a root that is in a trust store (OS bundle, or one found in this scan)
    fingerprint: str = ""         # SHA-256 of the certificate, first 16 hex digits


@dataclass
class Store:
    path: str
    kind: str                     # os, java, python, nss, macos, bundle
    count: int = 0
    by_key: dict = field(default_factory=dict)
    post_quantum: int = 0
    weak: int = 0                 # RSA < 2048, or signed with MD5/SHA-1 below the root
    expired: int = 0
    earliest: str = ""
    latest: str = ""
    note: str = ""


@dataclass
class Keystore:
    path: str
    format: str                   # pkcs12, jks, jceks, bks
    entries: int = 0
    private_keys: int = 0
    protection: str = ""
    legacy: bool = False
    default_password: str | None = None      # which well-known password opened it
    error: str | None = None


@dataclass
class InventoryScan:
    target: str
    kind: str
    root: str = ""
    items: list = field(default_factory=list)
    stores: list = field(default_factory=list)
    keystores: list = field(default_factory=list)
    libraries: list = field(default_factory=list)       # "OpenSSL 3.0.13 (/usr/lib/libcrypto.so.3)"
    files_seen: int = 0
    files_read: int = 0
    notes: list = field(default_factory=list)
    error: str | None = None
    error_detail: str | None = None
    scanned_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- items from parsed objects

def _iso(d: datetime | None) -> str:
    return d.strftime("%Y-%m-%d") if d else ""


def cert_item(path: str, der: bytes, container: str) -> Item:
    c = x509.parse_cert(der)
    return Item(path, "CA certificate" if c.is_ca else "certificate", c.key.label, c.key.category,
                fingerprint=hashlib.sha256(der).hexdigest()[:16],
                subject=c.subject, issuer=c.issuer, sig_alg=c.sig_alg, not_after=_iso(c.not_after),
                expired=bool(c.not_after and c.not_after < NOW()), is_ca=c.is_ca, self_signed=c.self_signed,
                container=container)


_STORE_FPS: set = set()                  # fingerprints of every root seen in a trust store during this run


def _text(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def os_root_fingerprints() -> set:
    fps = set()
    for p in OS_BUNDLES:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                fps |= {hashlib.sha256(d).hexdigest()[:16] for _, d, _ in x509.pem_blocks(f.read())}
        except OSError:
            continue
    return fps


def summarize_store(path: str, kind: str, ders: list[bytes], note: str = "") -> Store:
    s = Store(path, kind, note=note)
    _STORE_FPS.update(hashlib.sha256(d).hexdigest()[:16] for d in ders)
    labels, afters = Counter(), []
    for der in ders:
        try:
            c = x509.parse_cert(der)
        except (x509.DerError, IndexError, ValueError):
            continue
        s.count += 1
        labels[c.key.label] += 1
        s.post_quantum += c.key.category in (C.PQ, C.HYBRID)
        s.weak += (c.key.alg == "RSA" and (c.key.bits or 0) < 2048) or \
                  (not c.self_signed and re.search(r"md5|sha1", c.sig_alg, re.I) is not None)
        if c.not_after:
            afters.append(c.not_after)
            s.expired += c.not_after < NOW()
    s.by_key = dict(labels.most_common())
    if afters:
        s.earliest, s.latest = _iso(min(afters)), _iso(max(afters))
    return s


def _perm_open(path: str) -> bool:
    try:
        return bool(os.stat(path).st_mode & stat.S_IROTH)
    except OSError:
        return False


def analyze_pem_text(path: str, text: str, container: str = "pem", check_perms: bool = True) -> tuple[list[Item], list[Store]]:
    items: list[Item] = []
    certs: list[tuple[bytes, Item]] = []
    for label, der, enc_hdr in x509.pem_blocks(text):
        try:
            if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                certs.append((der, cert_item(path, der, container)))
            elif label == "PKCS7":
                for d in x509.pkcs7_certs(der):
                    certs.append((d, cert_item(path, d, "pkcs7")))
            elif label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
                k = x509.parse_csr(der)
                items.append(Item(path, "CSR", k.label, k.category, container=container))
            elif label in ("PUBLIC KEY", "RSA PUBLIC KEY"):
                if label == "RSA PUBLIC KEY":
                    k = x509.KeyInfo("RSA", x509.integer_bits(x509.read(der).children()[0]))
                else:
                    k = x509.spki(x509.read(der))
                items.append(Item(path, "public key", k.label, k.category, container=container))
            elif label == "OPENSSH PRIVATE KEY":
                block = re.search(r"-----BEGIN OPENSSH PRIVATE KEY-----.*?-----END OPENSSH PRIVATE KEY-----", text, re.S)
                blob, encrypted, _ = ssh.parse_private(block.group(0))
                kt, lbl, _ = ssh.describe_blob(blob) if blob else ("?", "unknown", None)
                items.append(Item(path, "private key", lbl, C.CLASSICAL if blob else C.UNKNOWN, encrypted=encrypted,
                                  open_perms=check_perms and _perm_open(path), container="openssh"))
            elif label.endswith("PRIVATE KEY"):
                hint = label.replace(" PRIVATE KEY", "").replace("PRIVATE KEY", "")
                if enc_hdr:                                    # legacy PEM encryption: the body is ciphertext
                    alg = {"RSA": "RSA", "EC": "EC", "DSA": "DSA"}.get(hint, "unknown")
                    k, encrypted = x509.KeyInfo(alg), True
                else:
                    pk = x509.parse_private_der(der, hint)
                    k, encrypted = pk.key, pk.encrypted
                items.append(Item(path, "private key", k.label if k.alg != "unknown" else "unknown (encrypted)",
                                  k.category, encrypted=encrypted, open_perms=check_perms and _perm_open(path),
                                  container=container))
        except (x509.DerError, IndexError, ValueError, struct.error):
            items.append(Item(path, "unreadable", label.lower(), C.UNKNOWN, container=container, note="could not parse"))
    stores = []
    if len(certs) >= BUNDLE_MIN and sum(i.is_ca for _, i in certs) >= len(certs) * 0.9:
        stores.append(summarize_store(path, "bundle", [d for d, _ in certs]))
    else:
        items += [i for _, i in certs]
    if "-----BEGIN PGP " in text:
        items += pgp_items(path, text)
    return items, stores


# ---------------------------------------------------------------- PGP

PGP_ALGS = {1: "RSA", 2: "RSA", 3: "RSA", 16: "Elgamal", 17: "DSA", 18: "ECDH", 19: "ECDSA", 22: "EdDSA",
            25: "X25519", 26: "X448", 27: "Ed25519", 28: "Ed448",
            30: "ML-DSA-65+Ed25519", 31: "ML-DSA-87+Ed448", 32: "SLH-DSA-SHAKE-128s", 33: "SLH-DSA-SHAKE-128f",
            34: "SLH-DSA-SHAKE-256s", 35: "ML-KEM-768+X25519", 36: "ML-KEM-1024+X448"}
PGP_CURVES = {"2b06010401da470f01": "Ed25519", "2b060104019755010501": "Curve25519",
              "2a8648ce3d030107": "P-256", "2b81040022": "P-384", "2b81040023": "P-521",
              "2b2403030208010107": "brainpoolP256r1", "2b240303020801010b": "brainpoolP384r1",
              "2b240303020801010d": "brainpoolP512r1"}


def pgp_category(alg: int) -> str:
    if alg in (30, 31, 35, 36, 8):           # 8: GnuPG 2.5's Kyber composite
        return C.HYBRID
    if alg in (32, 33, 34):
        return C.PQ
    return C.CLASSICAL


def pgp_label(alg: int, body: bytes) -> str:
    name = PGP_ALGS.get(alg, f"algorithm {alg}")
    if alg in (1, 2, 3, 16, 17) and len(body) >= 2:
        return f"{name} {struct.unpack('>H', body[:2])[0]}"
    if alg in (18, 19, 22) and body:
        curve = PGP_CURVES.get(body[1:1 + body[0]].hex(), "unknown curve")
        return f"{name} {curve}"
    return name


def pgp_packets(data: bytes):
    i = 0
    while i < len(data):
        b = data[i]
        if not b & 0x80:
            return
        if b & 0x40:                                       # new format
            tag, o = b & 0x3F, data[i + 1]
            if o < 192:
                n, i = o, i + 2
            elif o < 224:
                n, i = ((o - 192) << 8) + data[i + 2] + 192, i + 3
            elif o == 255:
                n, i = struct.unpack(">I", data[i + 2:i + 6])[0], i + 6
            else:
                return                                     # partial lengths: not used for keys
        else:
            tag, lt = (b >> 2) & 0x0F, b & 3
            if lt == 3:
                n, i = len(data) - i - 1, i + 1
            else:
                k = (1, 2, 4)[lt]
                n, i = int.from_bytes(data[i + 1:i + 1 + k], "big"), i + 1 + k
        yield tag, data[i:i + n]
        i += n


def pgp_items(path: str, text: str) -> list[Item]:
    import base64
    out = []
    for m in re.finditer(r"-----BEGIN PGP (PUBLIC|PRIVATE) KEY BLOCK-----(.*?)-----END PGP \1 KEY BLOCK-----", text, re.S):
        body = m.group(2).strip().split("\n\n", 1)[-1] if re.match(r"\s*[A-Za-z]+: ", m.group(2).strip()) else m.group(2)
        b64 = "".join(ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("="))
        try:
            data = base64.b64decode(b64)
        except ValueError:
            continue
        uid = ""
        for tag, pkt in pgp_packets(data):
            if tag == 13 and not uid:
                uid = pkt.decode("utf-8", "replace")
            if tag in (5, 6, 7, 14) and len(pkt) > 6:
                ver = pkt[0]
                alg = pkt[5]
                material = pkt[10:] if ver in (5, 6) else pkt[6:]
                what = ("PGP secret " if tag in (5, 7) else "PGP ") + ("subkey" if tag in (7, 14) else "key")
                out.append(Item(path, what, pgp_label(alg, material), pgp_category(alg), container="pgp"))
        for it in out:
            if not it.subject:
                it.subject = uid
    return out


def gpg_items(homedir: str | None) -> tuple[list[Item], str | None]:
    exe = shutil.which("gpg") or shutil.which("gpg2")
    if not exe:
        return [], "gpg not found"
    base = [exe, "--batch", "--with-colons", "--fixed-list-mode"] + (["--homedir", homedir] if homedir else [])
    items, uid = [], ""
    for flag in ("--list-keys", "--list-secret-keys"):
        try:
            out = subprocess.run(base + [flag], capture_output=True, text=True, timeout=30).stdout
        except (OSError, subprocess.TimeoutExpired) as e:
            return items, str(e)
        primary_uid = ""
        for ln in out.splitlines():
            f = ln.split(":")
            if f[0] in ("pub", "sub", "sec", "ssb") and len(f) > 6:
                alg, bits = int(f[3] or 0), f[2]
                curve = f[16] if len(f) > 16 else ""
                if curve:
                    label = f"{PGP_ALGS.get(alg, 'algorithm ' + str(alg))} {curve}"
                    cat = C.HYBRID if re.search(r"ky|mlkem|mldsa", curve, re.I) else pgp_category(alg)
                else:
                    label, cat = f"{PGP_ALGS.get(alg, 'algorithm ' + str(alg))} {bits}", pgp_category(alg)
                exp = datetime.fromtimestamp(int(f[6]), timezone.utc) if f[6].isdigit() else None
                what = {"pub": "PGP key", "sub": "PGP subkey", "sec": "PGP secret key", "ssb": "PGP secret subkey"}[f[0]]
                if f[0] in ("pub", "sec"):
                    primary_uid = ""
                it = Item(f"{homedir or '~/.gnupg'}#{f[4]}", what, label, cat, not_after=_iso(exp),
                          expired=f[1] == "e" or bool(exp and exp < NOW()), container="gpg",
                          subject=primary_uid, note="revoked" if f[1] == "r" else "")
                items.append(it)
            elif f[0] == "uid" and len(f) > 9 and not primary_uid:
                primary_uid = f[9]
                if items and not items[-1].subject:
                    items[-1].subject = primary_uid
    # your own keys appear in both listings: keep the secret entry only
    secret = {i.path for i in items if "secret" in i.what}
    items = [i for i in items if "secret" in i.what or i.path not in secret]
    return items, None


# ---------------------------------------------------------------- keystores

def parse_jks(data: bytes) -> tuple[str, list[tuple[str, str, list[bytes]]], int | None]:
    """(format, [(entry type, alias, cert DERs)], end offset if fully parsed)."""
    magic, version, count = struct.unpack(">III", data[:12])
    fmt = {0xFEEDFEED: "jks", 0xCECECECE: "jceks"}[magic]
    i, entries = 12, []

    def u4():
        nonlocal i
        v = struct.unpack(">I", data[i:i + 4])[0]
        i += 4
        return v

    def utf():
        nonlocal i
        n = struct.unpack(">H", data[i:i + 2])[0]
        s = data[i + 2:i + 2 + n].decode("utf-8", "replace")
        i += 2 + n
        return s

    for _ in range(count):
        tag = u4()
        alias = utf()
        i += 8                                             # timestamp
        if tag == 1:
            n = u4()                                       # (not `i += u4()`: u4 moves i itself)
            i += n                                         # the protected key: skipped, never decrypted
            chain = []
            for _ in range(u4()):
                if version == 2:
                    utf()
                n = u4()
                chain.append(data[i:i + n])
                i += n
            entries.append(("private key", alias, chain))
        elif tag == 2:
            if version == 2:
                utf()
            n = u4()
            entries.append(("trusted certificate", alias, [data[i:i + n]]))
            i += n
        elif tag == 3:                                     # JCEKS secret key: a Java serialized object
            entries.append(("secret key", alias, []))
            return fmt, entries, None
        else:
            return fmt, entries, None
    return fmt, entries, i


def jks_password(data: bytes, end: int, candidates) -> str | None:
    digest = data[end:end + 20]
    for pw in candidates:
        h = hashlib.sha1(pw.encode("utf-16-be") + b"Mighty Aphrodite" + data[:end]).digest()
        if h == digest:
            return pw
    return None


def scan_jks(path: str, data: bytes) -> tuple[Keystore, list[Item], list[Store]]:
    fmt, entries, end = parse_jks(data)
    ks = Keystore(path, fmt, entries=len(entries), private_keys=sum(e[0] != "trusted certificate" for e in entries),
                  protection="JKS proprietary key protection, SHA-1 integrity" if fmt == "jks"
                  else "JCEKS (PBE with MD5 and 3DES), SHA-1 integrity", legacy=True)
    user = os.environ.get(PASS_ENV)
    if end is not None:
        pw = jks_password(data, end, ([user] if user else []) + list(DEFAULT_PASSWORDS))
        if pw is not None and pw != user:
            ks.default_password = pw or "(empty)"
    trusted = [e for e in entries if e[0] == "trusted certificate"]
    items, stores = [], []
    if len(trusted) >= BUNDLE_MIN and ks.private_keys == 0:
        stores.append(summarize_store(path, "java", [e[2][0] for e in trusted]))
    else:
        for kind, alias, chain in entries:
            if not chain:
                items.append(Item(f"{path}#{alias}", kind, "symmetric key", C.UNKNOWN, container=fmt))
                continue
            try:
                it = cert_item(f"{path}#{alias}", chain[0], fmt)
            except (x509.DerError, IndexError, ValueError):
                continue
            if kind == "private key":
                it.what, it.note = "private key", f"with certificate {x509.common_name(it.subject)}"
            items.append(it)
    return ks, items, stores


def scan_pkcs12(path: str, ossl_path: str | None) -> tuple[Keystore, list[Item]]:
    ks = Keystore(path, "pkcs12")
    if not ossl_path:
        ks.error = "needs the openssl command to read PKCS#12"
        return ks, []
    user = os.environ.get(PASS_ENV)
    tries = ([(user, False)] if user else []) + [(p, True) for p in DEFAULT_PASSWORDS if p != user]
    last = ""
    for pw, is_default in tries:
        for legacy in ([], ["-legacy"]):
            env = dict(os.environ, PQSCAN_P12=pw)
            try:
                p = subprocess.run([ossl_path, "pkcs12", "-in", path, "-info", "-nokeys", "-passin", "env:PQSCAN_P12", *legacy],
                                   capture_output=True, text=True, timeout=30, env=env)
            except (OSError, subprocess.TimeoutExpired) as e:
                ks.error = str(e)
                return ks, []
            last = p.stderr
            if p.returncode == 0:
                info = p.stderr
                parts = {}
                for what, val in re.findall(r"(Shrouded Keybag|PKCS7 Encrypted data|MAC): ([^\n]+)", info):
                    parts.setdefault({"Shrouded Keybag": "keys", "PKCS7 Encrypted data": "certificates",
                                      "MAC": "MAC"}[what], val.split(", Iteration")[0])
                ks.protection = "; ".join(f"{k} {v}" for k, v in parts.items())
                ks.legacy = bool(re.search(r"RC2|3DES|DES-EDE|pbeWithSHA1|MAC: sha1\b|MAC: md5", info, re.I))
                ks.private_keys = len(re.findall(r"Shrouded Keybag|Key bag", info))
                if is_default:
                    ks.default_password = pw or "(empty)"
                items = []
                for _, der, _ in x509.pem_blocks(p.stdout):
                    try:
                        items.append(cert_item(path, der, "pkcs12"))
                    except (x509.DerError, IndexError, ValueError):
                        pass
                ks.entries = len(items) + ks.private_keys
                if ks.private_keys and items:                # the key's type is its certificate's
                    leaf = next((i for i in items if not i.is_ca), items[0])
                    items.append(Item(path, "private key", leaf.label, leaf.category, encrypted=True,
                                      container="pkcs12", note=f"with certificate {x509.common_name(leaf.subject)}"))
                return ks, items
            if "unsupported" not in p.stderr.lower() and "legacy" not in p.stderr.lower():
                break                                      # wrong password: -legacy won't help
    ks.error = ("password needed: set " + PASS_ENV) if re.search(r"mac verify|invalid password", last, re.I) \
        else (last.strip().splitlines() or ["unreadable"])[-1][:200]
    return ks, []


# ---------------------------------------------------------------- one file

def looks_pfx(data: bytes) -> bool:
    try:
        kids = x509.read(data).children()
        return kids[0].tag == 0x02 and kids[0].value == b"\x03" and kids[1].tag == 0x30
    except (x509.DerError, IndexError):
        return False


def analyze_file(path: str, data: bytes, res: InventoryScan, ossl_path: str | None, display: str | None = None,
                 check_perms: bool = True) -> None:
    shown = display or path
    if data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
        try:
            ks, items, stores = scan_jks(shown, data)
        except (struct.error, KeyError, IndexError):
            res.items.append(Item(shown, "unreadable", "Java keystore", C.UNKNOWN, note="could not parse"))
            return
        res.keystores.append(ks)
        res.items += items
        res.stores += stores
        return
    if path.lower().endswith((".bks", ".uber")):
        res.keystores.append(Keystore(shown, "bks", legacy=True, error="BKS is not decoded; convert to PKCS#12 to inventory it"))
        return
    text = None
    if b"-----BEGIN " in data[:MAX_TEXT]:
        text = data.decode("utf-8", "replace")
    if text is not None:
        items, stores = analyze_pem_text(shown, text, check_perms=check_perms)
        res.items += items
        res.stores += stores
        return
    ext = os.path.splitext(path)[1].lower()
    if ext in (".yaml", ".yml", ".json"):
        res.items += k8s_manifest_items(shown, data.decode("utf-8", "replace"))
        return
    if data[:1] == b"\x30":
        if looks_pfx(data) and display is None:
            ks, items = scan_pkcs12(path, ossl_path)
            res.keystores.append(ks)
            res.items += items
            return
        for attempt in ("cert", "pkcs7", "key", "spki"):
            try:
                if attempt == "cert":
                    res.items.append(cert_item(shown, data, "der"))
                elif attempt == "pkcs7":
                    certs = x509.pkcs7_certs(data)
                    if len(certs) >= BUNDLE_MIN:
                        res.stores.append(summarize_store(shown, "bundle", certs))
                    else:
                        res.items += [cert_item(shown, d, "pkcs7") for d in certs]
                elif attempt == "key":
                    pk = x509.parse_private_der(data)
                    if pk.key.alg == "unknown" and not pk.encrypted:
                        raise ValueError
                    res.items.append(Item(shown, "private key", pk.key.label if not pk.encrypted else "unknown (encrypted)",
                                          pk.key.category, encrypted=pk.encrypted,
                                          open_perms=check_perms and _perm_open(path), container="der"))
                else:
                    k = x509.spki(x509.read(data))
                    res.items.append(Item(shown, "public key", k.label, k.category, container="der"))
                return
            except (x509.DerError, IndexError, ValueError, struct.error, AttributeError):
                continue
    if data[:1] in (b"\x99", b"\x98", b"\x95", b"\xc6", b"\xc5") and ext in (".gpg", ".pgp", ".asc", ".key"):
        for tag, pkt in pgp_packets(data):
            if tag in (5, 6, 7, 14) and len(pkt) > 6:
                res.items.append(Item(shown, "PGP key", pgp_label(pkt[5], pkt[10:] if pkt[0] in (5, 6) else pkt[6:]),
                                      pgp_category(pkt[5]), container="pgp"))


def wanted(path: str, size: int) -> bool:
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    if ext in SKIP_EXTS:
        return False
    if ext in BINARY_EXTS or name in ("cacerts", "jssecacerts") or name.startswith("id_"):
        return size <= MAX_BINARY
    return size <= MAX_TEXT


def walk(root: str, denied: list | None = None):
    if os.path.isfile(root):
        yield root
        return
    on_error = (lambda e: denied.append(e.filename)) if denied is not None else None
    for d, dirs, files in os.walk(root, onerror=on_error):
        if d.startswith(SKIP_ROOTS) and d != root:
            dirs[:] = []
            continue
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not os.path.islink(os.path.join(d, x)))
        for f in sorted(files):
            yield os.path.join(d, f)


# ---------------------------------------------------------------- Kubernetes

K8S_DATA_RE = re.compile(r"""["']?([\w.-]+\.(?:crt|pem|key|cert))["']?\s*:\s*["']?([A-Za-z0-9+/=]{60,})["']?""")


def k8s_manifest_items(path: str, text: str) -> list[Item]:
    import base64
    items = []
    for m in K8S_DATA_RE.finditer(text):
        try:
            decoded = base64.b64decode(m.group(2)).decode("utf-8", "replace")
        except ValueError:
            continue
        if "-----BEGIN " in decoded:
            found, _ = analyze_pem_text(f"{path}#{m.group(1)}", decoded, container="k8s", check_perms=False)
            items += found
    for doc in re.split(r"(?m)^---\s*$", text):
        if re.search(r"(?m)^kind:\s*Certificate\s*$", doc) and "cert-manager.io" in doc:
            items.append(cert_manager_item(path, _yaml_get(doc, "name") or "?", _yaml_get(doc, "algorithm"), _yaml_get(doc, "size")))
    return items


def _yaml_get(doc: str, key: str) -> str | None:
    m = re.search(rf"(?m)^\s*{key}:\s*['\"]?([\w.-]+)", doc)
    return m.group(1) if m else None


def cert_manager_item(where: str, name: str, alg: str | None, size) -> Item:
    alg = (alg or "RSA").upper()
    if alg == "RSA":
        label = f"RSA {size or 2048}"
    elif alg == "ECDSA":
        label = f"ECDSA P-{size or 256}"
    else:
        label = alg.title() if alg == "ED25519" else alg
    cat = C.PQ if alg.startswith(("ML-DSA", "MLDSA")) else C.CLASSICAL
    return Item(f"{where}#{name}", "cert-manager Certificate", label, cat, container="cert-manager",
                note="" if alg != "RSA" or size else "RSA 2048 is cert-manager's default when privateKey is unset")


def scan_k8s(res: InventoryScan, context: str | None, timeout: float) -> None:
    exe = shutil.which("kubectl")
    if not exe:
        res.error, res.error_detail = "unexpected", "kubectl not found"
        return
    base = [exe] + (["--context", context] if context else [])

    def get(*args):
        try:
            p = subprocess.run(base + list(args) + ["-o", "json"], capture_output=True, text=True, timeout=timeout * 4)
        except (OSError, subprocess.TimeoutExpired) as e:
            return None, str(e)
        if p.returncode != 0:
            return None, p.stderr.strip()
        try:
            return json.loads(p.stdout), None
        except ValueError:
            return None, "kubectl returned no JSON"

    import base64
    data, err = get("get", "secrets", "-A", "--field-selector", "type=kubernetes.io/tls")
    if data is None:
        res.error, res.error_detail = "connect", f"kubectl: {err}"
        return
    secrets = data.get("items", [])
    for ns, name in (("istio-system", "istio-ca-secret"), ("istio-system", "cacerts"), ("linkerd", "linkerd-identity-issuer")):
        one, _ = get("get", "secret", "-n", ns, name)
        if one:
            secrets.append(one)
    for s in secrets:
        md = s.get("metadata", {})
        where = f"k8s:{md.get('namespace', '?')}/{md.get('name', '?')}"
        for key, val in (s.get("data") or {}).items():
            if not re.search(r"\.(crt|pem|key|cert)$", key):
                continue
            try:
                text = base64.b64decode(val).decode("utf-8", "replace")
            except ValueError:
                continue
            found, _ = analyze_pem_text(f"{where}#{key}", text, container="k8s", check_perms=False)
            res.items += found
    res.files_read = len(secrets)
    certs, err = get("get", "certificates.cert-manager.io", "-A")
    if certs is None:
        res.notes.append("cert-manager not installed (or no access)")
    else:
        for c in certs.get("items", []):
            md, pk = c.get("metadata", {}), (c.get("spec", {}).get("privateKey") or {})
            res.items.append(cert_manager_item(f"k8s:{md.get('namespace')}", md.get("name", "?"), pk.get("algorithm"), pk.get("size")))


# ---------------------------------------------------------------- container images

LIB_RE = re.compile(r"(^|/)(libcrypto|libssl)[.-][^/]*\.so[.\d]*$|(^|/)libcrypto\.so")
IMAGE_PATHS = re.compile(r"(^|/)(etc/ssl|etc/pki|usr/share/ca-certificates|etc/ca-certificates)/|cacerts$|\.(pem|crt|cer|key|p12|pfx|jks|der)$")


def scan_image(res: InventoryScan, ref: str, timeout: float, ossl_path: str | None) -> None:
    if not shutil.which("docker"):
        res.error, res.error_detail = "unexpected", "docker not found"
        return
    try:
        p = subprocess.run(["docker", "create", ref], capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as e:
        res.error, res.error_detail = "connect", str(e)
        return
    if p.returncode != 0:
        err = re.sub(r"^Error response from daemon:\s*", "", p.stderr.strip().splitlines()[-1] if p.stderr.strip() else "failed")
        res.error, res.error_detail = "connect", f"docker create {ref}: {err[:300]}"
        return
    cid = p.stdout.strip()
    try:
        exp = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        with tarfile.open(fileobj=exp.stdout, mode="r|") as tar:
            for m in tar:
                if not m.isfile():
                    continue
                res.files_seen += 1
                name = m.name.lstrip("./")
                is_lib = bool(LIB_RE.search(name))
                if not (is_lib or IMAGE_PATHS.search(name)) or m.size > MAX_BINARY:
                    continue
                f = tar.extractfile(m)
                data = f.read() if f else b""
                res.files_read += 1
                if is_lib:
                    v = re.search(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)", data)
                    if v and "libcrypto" in name:
                        res.libraries.append(f"OpenSSL {v.group(1).decode()} (/{name})")
                    continue
                analyze_file("/" + name, data, res, ossl_path, display=f"image:{ref}:/{name}", check_perms=False)
        exp.wait(timeout=60)
    finally:
        subprocess.run(["docker", "rm", cid], capture_output=True, timeout=60)


# ---------------------------------------------------------------- trust stores on this machine

OS_BUNDLES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem",
              "/etc/ssl/cert.pem", "/usr/local/share/certs/ca-root-nss.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem")


def scan_truststores(res: InventoryScan) -> None:
    seen = set()

    def once(p):
        r = os.path.realpath(p)
        if r in seen or not os.path.isfile(r):
            return False
        seen.add(r)
        return True

    for p in OS_BUNDLES:
        if once(p):
            ders = [d for lbl, d, _ in x509.pem_blocks(_text(p)) if "CERTIFICATE" in lbl]
            res.stores.append(summarize_store(p, "os", ders, note="this machine's TLS trust store"))
    if sys.platform == "darwin" and shutil.which("security"):
        for kc in ("/System/Library/Keychains/SystemRootCertificates.keychain", "/Library/Keychains/System.keychain"):
            try:
                out = subprocess.run(["security", "find-certificate", "-a", "-p", kc], capture_output=True, text=True, timeout=60).stdout
            except (OSError, subprocess.TimeoutExpired):
                continue
            ders = [d for _, d, _ in x509.pem_blocks(out)]
            if ders:
                res.stores.append(summarize_store(kc, "macos", ders))
    java = [os.path.join(os.environ.get("JAVA_HOME", "/nonexistent"), "lib/security/cacerts"), "/etc/ssl/certs/java/cacerts"]
    java += glob.glob("/usr/lib/jvm/*/lib/security/cacerts") + glob.glob("/usr/lib/jvm/*/jre/lib/security/cacerts")
    java += glob.glob("/Library/Java/JavaVirtualMachines/*/Contents/Home/lib/security/cacerts")
    java += glob.glob("/opt/homebrew/opt/openjdk*/libexec/openjdk.jdk/Contents/Home/lib/security/cacerts")
    for p in java:
        if once(p):
            with open(p, "rb") as f:
                data = f.read(MAX_BINARY)
            before = len(res.stores)
            analyze_file(p, data, res, openssl_mod.which_any())
            for s in res.stores[before:]:
                s.kind, s.note = "java", "Java runtime trust store"
    py = set(glob.glob(os.path.join(sys.prefix, "lib/python3*/site-packages/certifi/cacert.pem")))
    py |= set(glob.glob(os.path.expanduser("~/.local/lib/python3*/site-packages/certifi/cacert.pem")))
    py |= set(glob.glob("/usr/lib/python3*/dist-packages/certifi/cacert.pem"))
    py |= set(glob.glob(os.path.join(sys.prefix, "lib/python3*/site-packages/pip/_vendor/certifi/cacert.pem")))
    py |= set(glob.glob("/usr/lib/python3*/dist-packages/pip/_vendor/certifi/cacert.pem"))
    for p in sorted(py):
        if once(p):
            ders = [d for _, d, _ in x509.pem_blocks(_text(p))]
            res.stores.append(summarize_store(p, "python", ders, note="Python certifi bundle (used by requests, pip)"))
    nss = [os.path.expanduser("~/.pki/nssdb/cert9.db")]
    for pattern in ("~/.mozilla/firefox/*/cert9.db", "~/snap/firefox/common/.mozilla/firefox/*/cert9.db",
                    "~/Library/Application Support/Firefox/Profiles/*/cert9.db"):
        nss += glob.glob(os.path.expanduser(pattern))
    for p in nss:
        if once(p):
            try:
                con = sqlite3.connect(f"file:{p}?mode=ro&immutable=1", uri=True)
                rows = con.execute("SELECT a11 FROM nssPublic WHERE a0 = X'00000001'").fetchall()
                con.close()
            except sqlite3.Error as e:
                res.notes.append(f"{p}: {e}")
                continue
            ders = [r[0] for r in rows if r[0]]
            res.stores.append(summarize_store(p, "nss", ders, note="NSS database: certificates you imported, and "
                                              "intermediates Firefox cached. Firefox's built-in roots live in the browser itself."))
    res.files_read = len(seen)
    if not res.stores:
        res.notes.append("no trust stores found in the usual places")


# ---------------------------------------------------------------- entry point

def scan(t, timeout: float = 15.0) -> InventoryScan:
    res = InventoryScan(target=t.label, kind=t.kind, root=t.host,
                        scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    ossl_path = openssl_mod.which_any()
    if t.kind == "files":
        root = os.path.abspath(os.path.expanduser(t.host or "."))
        res.root = root
        if not os.path.exists(root):
            res.error, res.error_detail = "unexpected", f"{root}: no such file or folder"
            return res
        seen_real, denied, denied_dirs = set(), 0, []
        for path in walk(root, denied_dirs):
            real = os.path.realpath(path)
            if real in seen_real:                          # hash symlinks in /etc/ssl/certs, etc.
                continue
            seen_real.add(real)
            if os.path.islink(path):
                path = real                                # report the file, not the link
            res.files_seen += 1
            if res.files_seen > MAX_FILES:
                res.notes.append(f"stopped after {MAX_FILES} files")
                break
            try:
                st = os.stat(path)
                if not stat.S_ISREG(st.st_mode) or not wanted(path, st.st_size):
                    continue
                with open(path, "rb") as f:
                    data = f.read(MAX_BINARY)
            except PermissionError:
                denied += 1
                continue
            except OSError:
                continue
            ext = os.path.splitext(path)[1].lower()
            if b"-----BEGIN " in data or data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce") or \
               ext in BINARY_EXTS or os.path.basename(path) in ("cacerts", "jssecacerts") or \
               (ext in (".yaml", ".yml", ".json") and b".crt" in data):
                res.files_read += 1
                analyze_file(path, data, res, ossl_path)
        if denied_dirs:
            res.notes.append(f"{len(denied_dirs)} folder(s) could not be opened ({', '.join(denied_dirs[:3])}"
                             f"{' …' if len(denied_dirs) > 3 else ''}); run as their owner, or with sudo, to include them")
        if denied:
            res.notes.append(f"{denied} file(s) could not be read (permission denied); run as their owner, or with sudo, to include them")
    elif t.kind == "truststores":
        scan_truststores(res)
    elif t.kind == "gpg":
        items, err = gpg_items(os.path.expanduser(t.host) if t.host else None)
        if err:
            res.error, res.error_detail = "unexpected", err
        res.items += items
    elif t.kind == "k8s":
        scan_k8s(res, t.host or None, timeout)
    elif t.kind == "image":
        scan_image(res, t.host, timeout, ossl_path)
    known = _STORE_FPS | (os_root_fingerprints() if t.kind != "image" else set())
    for it in res.items:
        if it.fingerprint and it.fingerprint in known and it.is_ca:
            it.public_root = True
    return res
