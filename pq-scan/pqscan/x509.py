"""Minimal DER / X.509 / key parsing in pure Python: enough to name every key and signature
algorithm, classical or post-quantum, without OpenSSL. Nothing here decrypts anything.

Reads: certificates, CSRs, PKCS#7 certificate bundles, SubjectPublicKeyInfo, PKCS#8 (plain and
encrypted), PKCS#1 RSA, SEC1 EC and DSA private keys, PEM or DER.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import classify as C

# ---------------------------------------------------------------- DER


class DerError(ValueError):
    pass


@dataclass
class Tlv:
    tag: int            # first identifier byte (class + constructed + number)
    start: int          # content start
    end: int            # content end
    buf: bytes

    @property
    def value(self) -> bytes:
        return self.buf[self.start:self.end]

    def children(self) -> list["Tlv"]:
        out, i = [], self.start
        while i < self.end:
            t = read(self.buf, i)
            out.append(t)
            i = t.end
        return out


def read(buf: bytes, i: int = 0) -> Tlv:
    if i + 2 > len(buf):
        raise DerError("truncated")
    tag = buf[i]
    i += 1
    if tag & 0x1F == 0x1F:                                # high tag number: skip its bytes
        while buf[i] & 0x80:
            i += 1
        i += 1
    n = buf[i]
    i += 1
    if n & 0x80:
        k = n & 0x7F
        if not 0 < k <= 4 or i + k > len(buf):
            raise DerError("bad length")
        n = int.from_bytes(buf[i:i + k], "big")
        i += k
    if i + n > len(buf):
        raise DerError("truncated")
    return Tlv(tag, i, i + n, buf)


def oid(t: Tlv) -> str:
    if t.tag != 0x06:
        raise DerError("not an OID")
    b = t.value
    if not b:
        raise DerError("empty OID")
    parts = [min(b[0] // 40, 2), b[0] - 40 * min(b[0] // 40, 2)]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def integer_bits(t: Tlv) -> int:
    b = t.value.lstrip(b"\x00")
    return (len(b) - 1) * 8 + b[0].bit_length() if b else 0


# ---------------------------------------------------------------- algorithm names

KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC", "1.2.840.10040.4.1": "DSA",
    "1.2.840.113549.1.3.1": "DH", "1.2.840.10046.2.1": "DH",
    "1.3.101.110": "X25519", "1.3.101.111": "X448", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
for _i, _n in enumerate(["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                         "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]):
    KEY_OIDS[f"2.16.840.1.101.3.4.3.{20 + _i}"] = "SLH-DSA-" + _n

CURVES = {
    "1.2.840.10045.3.1.7": ("P-256", 256), "1.3.132.0.34": ("P-384", 384), "1.3.132.0.35": ("P-521", 521),
    "1.3.132.0.10": ("secp256k1", 256), "1.2.840.10045.3.1.1": ("P-192", 192), "1.3.132.0.33": ("P-224", 224),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256), "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
    "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 512),
}

SIG_OIDS = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption", "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption", "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption", "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10040.4.3": "dsa-with-SHA1", "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256",
    "1.3.101.112": "ED25519", "1.3.101.113": "ED448",
}
SIG_OIDS.update({k: v for k, v in KEY_OIDS.items() if v.startswith(("ML-DSA", "SLH-DSA"))})

EKU = {"1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth", "1.3.6.1.5.5.7.3.3": "codeSigning",
       "1.3.6.1.5.5.7.3.4": "emailProtection", "1.3.6.1.5.5.7.3.8": "timeStamping", "1.3.6.1.5.5.7.3.9": "OCSPSigning",
       "1.3.6.1.5.5.7.3.36": "documentSigning", "1.2.840.113583.1.1.5": "documentSigning",
       "1.3.6.1.4.1.311.10.3.12": "documentSigning", "1.3.6.1.4.1.311.61.1.1": "codeSigning"}

NAME_OIDS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
             "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC"}


@dataclass
class KeyInfo:
    alg: str = "unknown"          # RSA, EC, Ed25519, ML-DSA-65 ...
    bits: int | None = None
    curve: str | None = None

    @property
    def label(self) -> str:
        if self.alg in ("RSA", "RSA-PSS", "DSA", "DH") and self.bits:
            return f"{self.alg} {self.bits}"
        if self.alg == "EC":
            return f"ECDSA {self.curve or '?'}"
        return self.alg

    @property
    def category(self) -> str:
        a = self.alg.upper()
        if a.startswith(("ML-DSA", "SLH-DSA", "ML-KEM")):
            return C.PQ
        if a == "UNKNOWN":
            return C.UNKNOWN
        return C.CLASSICAL


def alg_key(alg_id: Tlv, key_bits: bytes | None = None) -> KeyInfo:
    """KeyInfo from an AlgorithmIdentifier, plus the subjectPublicKey BIT STRING contents for sizes."""
    kids = alg_id.children()
    o = oid(kids[0])
    k = KeyInfo(KEY_OIDS.get(o, o))
    params = kids[1] if len(kids) > 1 else None
    try:
        if k.alg == "EC" and params is not None and params.tag == 0x06:
            k.curve, k.bits = CURVES.get(oid(params), (oid(params), None))
        elif k.alg in ("RSA", "RSA-PSS") and key_bits:
            k.bits = integer_bits(read(key_bits).children()[0])
        elif k.alg in ("DSA", "DH") and params is not None and params.tag == 0x30:
            k.bits = integer_bits(params.children()[0])
    except (DerError, IndexError):
        pass
    return k


def spki(t: Tlv) -> KeyInfo:
    alg_id, bits = t.children()[:2]
    return alg_key(alg_id, bits.value[1:])                # BIT STRING: skip the unused-bits byte


# ---------------------------------------------------------------- names and times

def name(t: Tlv) -> str:
    parts = []
    for rdn in t.children():
        for atv in rdn.children():
            kids = atv.children()
            try:
                key = NAME_OIDS.get(oid(kids[0]), oid(kids[0]))
                raw = kids[1].value
                val = raw.decode("utf-16-be") if kids[1].tag == 0x1E else raw.decode("utf-8", "replace")
                parts.append(f"{key}={val}")
            except (DerError, IndexError):
                continue
    return ", ".join(parts)


def common_name(dn: str) -> str:
    m = re.search(r"(?:^|, )CN=([^,]+)", dn)
    return m.group(1) if m else dn


def der_time(t: Tlv) -> datetime | None:
    s = t.value.decode("ascii", "replace").rstrip("Z")
    try:
        if t.tag == 0x17:                                 # UTCTime
            yy = int(s[:2])
            return datetime.strptime(("19" if yy >= 50 else "20") + s[:12], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
        return datetime.strptime(s[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# ---------------------------------------------------------------- certificates

@dataclass
class CertInfo:
    subject: str = ""
    issuer: str = ""
    key: KeyInfo = field(default_factory=KeyInfo)
    sig_alg: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None
    is_ca: bool = False
    serial_bits: int = 0
    eku: list = field(default_factory=list)          # extended key usage names (codeSigning, emailProtection ...)

    @property
    def self_signed(self) -> bool:
        return bool(self.subject) and self.subject == self.issuer

    @property
    def sig_category(self) -> str:
        return C.classify_sig(self.sig_alg) if self.sig_alg else C.UNKNOWN


def parse_cert(der: bytes) -> CertInfo:
    cert = read(der)
    if cert.tag != 0x30:
        raise DerError("not a SEQUENCE")
    tbs, sig_alg = cert.children()[:2]
    f = tbs.children()
    i = 1 if f[0].tag == 0xA0 else 0                      # [0] version
    c = CertInfo()
    c.serial_bits = integer_bits(f[i])
    so = oid(sig_alg.children()[0])
    c.sig_alg = SIG_OIDS.get(so, so)
    c.issuer = name(f[i + 2])
    validity = f[i + 3].children()
    c.not_before, c.not_after = der_time(validity[0]), der_time(validity[1])
    c.subject = name(f[i + 4])
    c.key = spki(f[i + 5])
    for x in f[i + 6:]:
        if x.tag == 0xA3:                                 # [3] extensions
            for ext in x.children()[0].children():
                kids = ext.children()
                if oid(kids[0]) == "2.5.29.37":           # extendedKeyUsage
                    c.eku = [EKU.get(oid(u), oid(u)) for u in read(kids[-1].value).children()]
                if oid(kids[0]) == "2.5.29.19":           # basicConstraints
                    bc = read(kids[-1].value)
                    inner = bc.children()
                    c.is_ca = bool(inner) and inner[0].tag == 0x01 and inner[0].value != b"\x00"
    return c


def parse_csr(der: bytes) -> KeyInfo:
    info = read(der).children()[0].children()
    return spki(info[2])


def pkcs7_certs(der: bytes) -> list[bytes]:
    ci = read(der).children()
    if oid(ci[0]) != "1.2.840.113549.1.7.2":
        raise DerError("not PKCS#7 signed data")
    sd = ci[1].children()[0].children()
    for x in sd:
        if x.tag == 0xA0:                                 # [0] IMPLICIT certificates
            return [x.buf[c_start(x2):x2.end] for x2 in x.children()]
    return []


def c_start(t: Tlv) -> int:
    """Where a TLV's header starts (to slice out a whole element)."""
    hdr = 2
    n = t.end - t.start
    if n >= 0x80:
        hdr += (n.bit_length() + 7) // 8
    return t.start - hdr


# ---------------------------------------------------------------- private keys

@dataclass
class PrivKey:
    key: KeyInfo
    encrypted: bool
    format: str                    # pkcs8, pkcs1, sec1, dsa, openssh, pkcs8-encrypted


def parse_private_der(der: bytes, hint: str = "") -> PrivKey:
    t = read(der)
    kids = t.children()
    if hint == "ENCRYPTED" or (len(kids) == 2 and kids[0].tag == 0x30 and kids[1].tag == 0x04):
        return PrivKey(KeyInfo(), True, "pkcs8-encrypted")
    if hint == "RSA" or (len(kids) >= 9 and all(k.tag == 0x02 for k in kids[:9])):
        return PrivKey(KeyInfo("RSA", integer_bits(kids[1])), False, "pkcs1")
    if hint == "EC" or (len(kids) >= 2 and kids[0].tag == 0x02 and kids[1].tag == 0x04 and len(kids) <= 4):
        k = KeyInfo("EC")
        for x in kids[2:]:
            if x.tag == 0xA0:
                k.curve, k.bits = CURVES.get(oid(x.children()[0]), (oid(x.children()[0]), None))
        return PrivKey(k, False, "sec1")
    if hint == "DSA":
        return PrivKey(KeyInfo("DSA", integer_bits(kids[1])), False, "dsa")
    # PKCS#8 PrivateKeyInfo: version, AlgorithmIdentifier, OCTET STRING
    k = alg_key(kids[1])
    if k.alg in ("RSA", "RSA-PSS"):
        try:
            k.bits = integer_bits(read(kids[2].value).children()[1])
        except (DerError, IndexError):
            pass
    return PrivKey(k, False, "pkcs8")


# ---------------------------------------------------------------- PEM

PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)


def pem_blocks(text: str) -> list[tuple[str, bytes, bool]]:
    """(label, DER, has an 'encrypted' PEM header) for every PEM block."""
    out = []
    for m in PEM_RE.finditer(text):
        body = m.group(2)
        encrypted = "Proc-Type: 4,ENCRYPTED" in body
        b64 = "".join(ln.strip() for ln in body.splitlines() if ln.strip() and ":" not in ln)
        try:
            der = base64.b64decode(b64)
        except ValueError:
            continue
        if len(der) < 16:                                 # an empty or placeholder block (e.g. in a regex)
            continue
        out.append((m.group(1), der, encrypted))
    return out
