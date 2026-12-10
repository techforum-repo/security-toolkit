"""The handshakes each TLS target gets, and parsing their output.

Every probe is one `openssl s_client` run. scan_target() returns a ScanResult that
rules.evaluate() turns into findings. Output formats checked against OpenSSL 3.5.10;
samples are in tests/fixtures/.
"""
from __future__ import annotations

import base64
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import openssl as ossl_mod
from .classify import PROBE_GROUPS

# name -> extra s_client arguments.
PROBES: dict[str, list[str]] = {
    # As a modern client: PQ + classical offered. -msg shows a HelloRetryRequest as a second ServerHello.
    "default": ["-showcerts", "-msg"],                                   # KX-002/004/005/007, ID-*, HY-*
    "classical_only": ["-groups", "X25519:secp256r1:secp384r1"],         # KX-004
    **{f"group:{g}": ["-groups", g] for g in PROBE_GROUPS},              # KX-001/003/006
    "tls1_3": ["-tls1_3"],                                               # PR-001
    "tls1_2": ["-tls1_2"],                                               # PR-002
    "tls1_2_krsa": ["-tls1_2", "-cipher", "kRSA:@SECLEVEL=0"],           # PR-004
    "tls1_2_dhe": ["-tls1_2", "-cipher", "kDHE:@SECLEVEL=0"],            # PR-005
    "tls1_2_broken": ["-tls1_2", "-cipher", "RC4:3DES:NULL:EXP:aNULL:@SECLEVEL=0"],  # PR-006
    "tls1_1": ["-tls1_1", "-cipher", "DEFAULT:@SECLEVEL=0"],             # PR-003
    "tls1_0": ["-tls1", "-cipher", "DEFAULT:@SECLEVEL=0"],               # PR-003
    # phase 2
    "no_sni": ["-noservername"],                                         # EP-003
    "sig_rsa": ["-sigalgs", "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:"
                "rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512"],   # ID-008
    "sig_ec": ["-sigalgs", "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519:ed448"],
    "sig_mldsa": ["-sigalgs", "mldsa44:mldsa65:mldsa87"],
    "quic": ["-quic", "-alpn", "h3", "-msg"],                            # EP-002 (group from the ServerHello)
}
# Probes whose leaf certificate is parsed too (ID-008, EP-003).
LEAF_PROBES = ("no_sni", "sig_rsa", "sig_ec", "sig_mldsa", "quic")
QUIC_TIMEOUT = 8.0          # UDP: a server without HTTP/3 never answers, so don't wait the full timeout

# TLS NamedGroup code points (IANA), for decoding a ServerHello's key_share.
GROUP_IDS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "X25519", 0x001e: "X448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}

# Errors that mean the target, not the probe, is unreachable.
TARGET_ERRORS = ("dns", "connect", "timeout", "not-tls")

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----\s+(.+?)\s+-----END CERTIFICATE-----", re.S)


@dataclass
class Cert:
    subject: str = ""
    issuer: str = ""
    key_alg: str = ""            # id-ecPublicKey, rsaEncryption, ED25519, ML-DSA-65 ...
    key_bits: int | None = None
    curve: str | None = None
    sig_alg: str = ""            # signature on this certificate, made by its issuer
    not_before: str = ""
    not_after: str = ""
    der_bytes: int = 0
    is_ca: bool = False

    @property
    def self_signed(self) -> bool:
        return bool(self.subject) and self.subject == self.issuer

    @property
    def key_label(self) -> str:
        """Readable key name: 'ECDSA P-256', 'RSA 2048', 'ML-DSA-65'."""
        a = self.key_alg
        if a == "id-ecPublicKey":
            return f"ECDSA {self.curve or ''}".strip()
        if a == "rsaEncryption" or a.lower().startswith("rsa"):
            return f"RSA {self.key_bits or ''}".strip()
        return a


@dataclass
class Handshake:
    ok: bool = False
    protocol: str | None = None
    cipher: str | None = None
    group: str | None = None     # "Negotiated TLS1.3 group" or from "Peer Temp Key"
    temp_key_bits: int | None = None
    peer_sig: str | None = None  # "Peer signature type" (CertificateVerify)
    verify: str | None = None    # "OK" or the error text
    hrr: bool = False
    client_cert_requested: bool = False
    client_cert_required: bool = False
    client_ca_names: list[str] = field(default_factory=list)
    error: str | None = None     # dns, connect, timeout, not-tls, alert, client-unsupported, handshake
    alert: str | None = None
    certs: list[Cert] = field(default_factory=list)


@dataclass
class ScanResult:
    target: str
    host: str
    port: int
    servername: str | None
    probes: dict[str, Handshake] = field(default_factory=dict)
    anchor: Cert | None = None   # trust anchor from the local store, if found
    anchor_subject: str | None = None
    error: str | None = None     # set when the target couldn't be scanned at all
    scanned_at: str = ""
    kind: str = "tls"
    service: str = "https"
    via_ip: bool = False         # connected to an address, presenting servername (origin check)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- parsing

def _first(pattern: str, text: str, flags: int = re.M) -> str | None:
    m = re.search(pattern, text, flags)
    return m.group(1).strip() if m else None


def parse_handshake(output: str) -> Handshake:
    """Parse one s_client run (certificates are parsed separately)."""
    h = Handshake()
    if "pq-scan: timeout" in output:
        h.error = "timeout"
        return h
    if re.search(r"Name does not resolve|Name has no usable address|Name or service not known|"
                 r"nodename nor servname|No address associated|Temporary failure in name resolution|"
                 r"BIO_lookup_ex", output):
        h.error = "dns"
        return h
    if re.search(r"no cipher match|no protocols available|Call to SSL_CONF_cmd", output):
        h.error = "client-unsupported"
        return h
    if "CONNECTED(" not in output and re.search(
            r"connect:errno=|Connection refused|Network is unreachable|No route to host|Connection timed out", output):
        h.error = "connect"
        return h

    cipher = _first(r"Cipher is (\S+)", output)
    h.protocol = _first(r"^Protocol: (\S+)", output) or _first(r"^New, (TLSv[\d.]+),", output)
    h.ok = bool(cipher) and cipher != "(NONE)"
    h.cipher = cipher if h.ok else None

    g = _first(r"^Negotiated TLS1\.3 group: (\S+)", output)
    if g and g != "<NULL>":
        h.group = g
    tk = _first(r"^(?:Peer|Server) Temp Key: (.+)$", output)
    if tk:                                   # "X25519, 253 bits" | "ECDH, secp384r1, 384 bits" | "DH, 2048 bits"
        parts = [p.strip() for p in tk.split(",")]
        if not h.group:
            h.group = parts[1] if parts[0] == "ECDH" and len(parts) > 2 else parts[0]
        bits = re.search(r"(\d+) bits", tk)
        h.temp_key_bits = int(bits.group(1)) if bits else None
    h.peer_sig = _first(r"^Peer signature type: (\S+)", output)
    if re.search(r"^Verification: OK", output, re.M):
        h.verify = "OK"
    else:
        h.verify = _first(r"^Verification error: (.+)$", output)
        if not h.verify and h.ok:
            code = _first(r"Verify return code: (\d+ \(.+\))", output)
            h.verify = "OK" if code and code.startswith("0 ") else code
    h.hrr = len(re.findall(r"^<<< .*Handshake.*ServerHello\s*$", output, re.M)) > 1
    if h.ok and not h.group:
        h.group = server_hello_group(output)
    h.client_cert_requested = bool(re.search(r"CertificateRequest|^Requested Signature Algorithms", output, re.M))
    h.client_cert_required = "alert certificate required" in output
    # s_client prints the session (with a cipher) before reading the server's verdict. An alert
    # after that means the server refused, except "certificate required": then the key exchange
    # and the server's certificate are real, and only our missing client certificate was refused.
    if h.ok and not h.client_cert_required and re.search(r":error:.*alert", output):
        h.ok, h.cipher = False, None
    m = re.search(r"^Acceptable client certificate CA names\n(.*?)^(?:Requested|Client Certificate|Shared|---)", output, re.M | re.S)
    if m:
        h.client_ca_names = [ln.strip() for ln in m.group(1).splitlines() if ln.strip()]

    if not h.ok:
        if re.search(r"wrong version number|packet length too long|record layer failure", output):
            h.error = "not-tls"
        else:
            h.alert = _first(r"alert ([a-z ]+?):", output) or _first(r"SSL alert number (\d+)", output)
            h.error = "alert" if h.alert else "handshake"
    return h


def server_hello_group(output: str) -> str | None:
    """Key exchange group from the last ServerHello in `-msg` output (QUIC prints no group line)."""
    blocks = re.findall(r"^<<< .*Handshake.*ServerHello\s*\n((?:[ \t]+[0-9a-f]{2}(?: [0-9a-f]{2})*\s*\n)+)", output, re.M)
    if not blocks:
        return None
    data = bytes.fromhex(" ".join(blocks[-1].split()))
    try:
        i = 4 + 2 + 32                                   # handshake header, legacy_version, random
        i += 1 + data[i]                                 # session id
        i += 2 + 1                                       # cipher suite, compression
        end = i + 2 + int.from_bytes(data[i:i + 2], "big")
        i += 2
        while i + 4 <= min(end, len(data)):
            etype, elen = int.from_bytes(data[i:i + 2], "big"), int.from_bytes(data[i + 2:i + 4], "big")
            if etype == 0x0033:                          # key_share: the group comes first
                gid = int.from_bytes(data[i + 4:i + 6], "big")
                return GROUP_IDS.get(gid, f"0x{gid:04x}")
            i += 4 + elen
    except IndexError:
        return None
    return None


def split_pems(output: str) -> list[str]:
    return [f"-----BEGIN CERTIFICATE-----\n{b}\n-----END CERTIFICATE-----\n" for b in PEM_RE.findall(output)]


def parse_cert_text(text: str, der_bytes: int = 0) -> Cert:
    """Parse `openssl x509 -noout -text` output for one certificate."""
    c = Cert(der_bytes=der_bytes)
    c.subject = _first(r"^\s+Subject: (.*)$", text) or ""
    c.issuer = _first(r"^\s+Issuer: (.*)$", text) or ""
    c.sig_alg = _first(r"^\s+Signature Algorithm: (\S+)", text) or ""
    c.key_alg = _first(r"^\s+Public Key Algorithm: (\S+)", text) or ""
    bits = _first(r"Public-Key: \((\d+) bit\)", text)
    c.key_bits = int(bits) if bits else None
    c.curve = _first(r"NIST CURVE: (\S+)", text) or _first(r"ASN1 OID: (\S+)", text)
    c.not_before = _first(r"Not Before\s*: (.+)$", text) or ""
    c.not_after = _first(r"Not After\s*: (.+)$", text) or ""
    c.is_ca = "CA:TRUE" in text
    return c


def parse_cert(ossl, pem: str) -> Cert:
    p = subprocess.run([ossl.path, "x509", "-noout", "-text"], input=pem.encode(), capture_output=True, timeout=15)
    body = "".join(pem.strip().splitlines()[1:-1])
    try:
        der = len(base64.b64decode(body))
    except ValueError:
        der = 0
    return parse_cert_text(p.stdout.decode("utf-8", "replace"), der)


def parse_date(s: str) -> datetime | None:
    """'Feb 13 10:06:42 2027 GMT' (day may be space-padded)."""
    try:
        return datetime.strptime(" ".join(s.split()), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def chain_anchor_subject(output: str) -> str | None:
    """Subject at the highest verify depth: the root the verifier actually used."""
    depths = re.findall(r"^depth=(\d+) (.+)$", output, re.M)
    if not depths:
        return None
    return max(depths, key=lambda d: int(d[0]))[1].strip()


# ---------------------------------------------------------------- trust store

_STORE: dict[str, Cert] | None = None


def trust_store_paths(ossl) -> list[str]:
    out = []
    if os.environ.get("SSL_CERT_FILE"):
        out.append(os.environ["SSL_CERT_FILE"])
    d = subprocess.run([ossl.path, "version", "-d"], capture_output=True, text=True).stdout
    m = re.search(r'"(.+)"', d)
    if m:
        out.append(os.path.join(m.group(1), "cert.pem"))
    out += ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"]
    return [p for p in out if os.path.isfile(p)]


def load_trust_store(ossl) -> dict[str, Cert]:
    """subject -> Cert for every root in the local bundle, parsed in one OpenSSL call."""
    global _STORE
    if _STORE is not None:
        return _STORE
    paths = trust_store_paths(ossl)
    _STORE = load_bundle(ossl, paths[0]) if paths else {}
    return _STORE


def load_bundle(ossl, path: str) -> dict[str, Cert]:
    """subject -> Cert for every certificate in a PEM bundle, in one OpenSSL call."""
    p7 = subprocess.run([ossl.path, "crl2pkcs7", "-nocrl", "-certfile", path], capture_output=True)
    txt = subprocess.run([ossl.path, "pkcs7", "-print_certs", "-text", "-noout"],
                         input=p7.stdout, capture_output=True).stdout.decode("utf-8", "replace")
    out: dict[str, Cert] = {}
    for block in re.split(r"(?m)^Certificate:\s*$", txt):
        if "Subject:" in block:
            c = parse_cert_text(block)
            out[c.subject] = c
    return out


# ---------------------------------------------------------------- scanning

def run_probe(ossl, t, name: str, timeout: float, cafile: str | None = None) -> tuple[str, str]:
    sni = None if name == "no_sni" else t.servername
    if name == "quic":
        timeout = min(timeout, QUIC_TIMEOUT)
    return name, ossl_mod.s_client(ossl, t.host, t.port, sni, PROBES[name], timeout, t.starttls, cafile)


def probes_for(t) -> list[str]:
    names = [n for n in PROBES if n != "default"]
    if not t.servername:
        names.remove("no_sni")
    if t.starttls or t.service != "https":
        names.remove("quic")                              # HTTP/3 only makes sense for HTTPS
    return names


def scan_target(ossl, t, timeout: float = 15.0, workers: int = 6, save_raw: str | None = None,
                cafile: str | None = None) -> ScanResult:
    """Run every probe against one TLS target (targets.Target)."""
    res = ScanResult(target=t.label, host=t.host, port=t.port, servername=t.servername, service=t.service,
                     via_ip=t.via_ip, scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))

    # The default probe first: if the target is unreachable, skip the rest.
    _, raw_default = run_probe(ossl, t, "default", timeout, cafile)
    raws = {"default": raw_default}
    d = parse_handshake(raw_default)
    res.probes["default"] = d
    if d.error in TARGET_ERRORS:
        res.error = d.error
        _save(save_raw, t.label, raws)
        return res

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for n, raw in ex.map(lambda n: run_probe(ossl, t, n, timeout, cafile), probes_for(t)):
            raws[n] = raw
            res.probes[n] = parse_handshake(raw)
    for n in LEAF_PROBES:
        p = res.probes.get(n)
        pems = split_pems(raws.get(n, ""))
        if p and p.ok and pems:
            p.certs = [parse_cert(ossl, pems[0])]

    d.certs = [parse_cert(ossl, pem) for pem in split_pems(raw_default)]
    res.anchor_subject = chain_anchor_subject(raw_default)
    store = dict(load_trust_store(ossl))
    if cafile:
        store.update(load_bundle(ossl, cafile))
    if res.anchor_subject in store:
        res.anchor = store[res.anchor_subject]
    elif d.certs and d.certs[-1].issuer in store:          # verification failed: best effort
        res.anchor_subject = d.certs[-1].issuer
        res.anchor = store[res.anchor_subject]
    _save(save_raw, t.label, raws)
    return res


def _save(directory: str | None, target: str, raws: dict[str, str]) -> None:
    """--save-raw: keep every probe's raw output, for fixtures and bug reports."""
    if not directory:
        return
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", target)
    os.makedirs(os.path.join(directory, safe), exist_ok=True)
    for n, raw in raws.items():
        name = re.sub(r"[^A-Za-z0-9._-]+", "_", n) + ".txt"
        with open(os.path.join(directory, safe, name), "w", encoding="utf-8") as f:
            f.write(raw)
