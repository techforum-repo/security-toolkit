"""Phase 6: signing keys and certificates.

Targets:
    signing:PATH     signed artifacts and signing material under a folder (or one file):
                     JAR/WAR/EAR/APK/AAB (v1 and v2/v3 signature blocks), Windows PE (Authenticode),
                     PDF signatures, S/MIME (.p7s, .p7m, .eml), SAML metadata, cosign keys and
                     Sigstore bundles, PGP keys, and certificates whose purpose (EKU) is code,
                     email, document or timestamp signing
    signing:         this machine's package repository signing keys (apt, rpm)
    saml:URL         SAML metadata fetched over HTTPS

Signatures are not verified: this is an inventory of which algorithms sign what.
"""
from __future__ import annotations

import base64
import json
import os
import re
import struct
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import classify as C
from . import inventory, jwks, x509

MAX_FILE = 200_000_000          # artifacts can be big; only small parts are read from zips
MAX_FILES = 200_000
REPO_KEY_DIRS = ("/etc/apt/trusted.gpg.d", "/etc/apt/keyrings", "/usr/share/keyrings", "/etc/pki/rpm-gpg",
                 "/usr/share/distribution-gpg-keys", "/etc/apk/keys", "/usr/share/apk/keys")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".gradle", ".m2", ".cache"}


@dataclass
class Signer:
    path: str
    artifact: str            # jar, apk, pe, pdf, smime, saml, cosign, sigstore, pgp, certificate, package-repo
    purpose: str             # code | container | package | document | email | timestamp | saml
    label: str
    category: str
    subject: str = ""
    issuer: str = ""
    not_after: str = ""
    expired: bool = False
    note: str = ""


@dataclass
class SigningScan:
    target: str
    root: str = ""
    kind: str = "signing"
    signers: list = field(default_factory=list)
    artifacts_seen: int = 0
    unsigned: int = 0
    notes: list = field(default_factory=list)
    error: str | None = None
    error_detail: str | None = None
    scanned_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _iso(d) -> str:
    return d.strftime("%Y-%m-%d") if d else ""


def signer_from_cert(path, der, artifact, purpose, note="") -> Signer:
    c = x509.parse_cert(der)
    return Signer(path, artifact, purpose, c.key.label, c.key.category, c.subject, c.issuer, _iso(c.not_after),
                  bool(c.not_after and c.not_after < datetime.now(timezone.utc)), note)


def leaf_certs(ders: list[bytes]) -> list[bytes]:
    """The signer(s) in a PKCS#7 bag: certificates that are not the issuer of another one in it."""
    infos = []
    for d in ders:
        try:
            infos.append((d, x509.parse_cert(d)))
        except (x509.DerError, IndexError, ValueError):
            continue
    issuers = {i.issuer for _, i in infos if i.issuer != i.subject}
    leaves = [d for d, i in infos if i.subject not in issuers and not i.is_ca]
    return leaves or [d for d, _ in infos[:1]]


def from_pkcs7(path, der, artifact, purpose, res: SigningScan, note="") -> None:
    try:
        certs = x509.pkcs7_certs(der)
    except (x509.DerError, IndexError, ValueError):
        res.notes.append(f"{path}: signature block could not be read")
        return
    for d in leaf_certs(certs):
        try:
            res.signers.append(signer_from_cert(path, d, artifact, purpose, note))
        except (x509.DerError, IndexError, ValueError):
            pass


# ---------------------------------------------------------------- artifact formats

def certs_in_blob(blob: bytes, limit: int = 20) -> list[bytes]:
    """Certificates found by trying every DER SEQUENCE start in a binary block (APK v2/v3 signing blocks)."""
    out, i = [], 0
    while len(out) < limit:
        i = blob.find(b"\x30\x82", i)
        if i < 0:
            break
        try:
            t = x509.read(blob, i)
            der = blob[i:t.end]
            x509.parse_cert(der)
            if der not in out:
                out.append(der)
            i = t.end
        except (x509.DerError, IndexError, ValueError, AttributeError):
            i += 2
    return out


MAX_SIG_ENTRY = 1_000_000        # a JAR signature block is a few KB; anything this big is not one
MAX_SIG_ENTRIES = 50             # signature files read from one archive (a real one has one to a few)
MAX_CENTRAL_DIR = 64_000_000     # zipfile reads the whole central directory into memory: about 1M entries
MAX_APK_SIG_BLOCK = 16_000_000   # an APK signing block is a few KB to a few hundred


def _zip_directory(f) -> tuple[int, int] | None:
    """(offset, size) of a zip's central directory, from its end records; None if there are none.
    Reads at most 64 KB plus a few bytes, whatever the size of the file."""
    f.seek(0, 2)
    size = f.tell()
    f.seek(max(0, size - 65_557))                    # EOCD (22 bytes) + the longest comment
    tail = f.read()
    e = tail.rfind(b"PK\x05\x06")
    if e < 0 or len(tail) - e < 22:
        return None
    cd_size, cd_off = struct.unpack("<II", tail[e + 12:e + 20])
    if cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:            # zip64: the real values are in its own end record
        loc = tail[e - 20:e] if e >= 20 else b""
        if loc[:4] != b"PK\x06\x07":
            return None
        f.seek(struct.unpack("<Q", loc[8:16])[0])
        rec = f.read(56)
        if rec[:4] != b"PK\x06\x06" or len(rec) < 56:
            return None
        cd_size, cd_off = struct.unpack("<QQ", rec[40:56])
    return cd_off, cd_size


def _apk_signing_block(f, cd_off: int) -> bytes | None:
    """The APK Signing Block, which sits just before the central directory (v2/v3 signatures)."""
    if cd_off < 32:
        return None
    f.seek(cd_off - 24)
    foot = f.read(24)
    if foot[8:] != b"APK Sig Block 42":
        return None
    blk_size = struct.unpack("<Q", foot[:8])[0]                  # counts everything after its first size field
    if blk_size < 24 or blk_size > MAX_APK_SIG_BLOCK or blk_size + 8 > cd_off:
        return None
    f.seek(cd_off - blk_size - 8)
    return f.read(blk_size + 8 - 24)


def scan_zip(path, shown, res: SigningScan) -> None:
    ext = os.path.splitext(path)[1].lower()
    artifact = "apk" if ext in (".apk", ".aab") else "jar"
    found = False
    try:
        with open(path, "rb") as f:
            where = _zip_directory(f)
            block = _apk_signing_block(f, where[0]) if where and artifact == "apk" else None
    except OSError:
        where, block = None, None
    if where is None:
        res.notes.append(f"{shown}: could not be read as a zip")
        return
    if where[1] > MAX_CENTRAL_DIR:
        res.notes.append(f"{shown}: zip directory of {where[1]} bytes, too large to read; skipped")
        return
    try:
        with zipfile.ZipFile(path) as z:
            sig = [n for n in z.namelist() if re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n, re.I)]
            if len(sig) > MAX_SIG_ENTRIES:
                res.notes.append(f"{shown}: {len(sig)} signature files, reading the first {MAX_SIG_ENTRIES}")
            for n in sig[:MAX_SIG_ENTRIES]:
                found = True
                info = z.getinfo(n)
                if info.file_size > MAX_SIG_ENTRY or info.compress_size > MAX_SIG_ENTRY:
                    res.notes.append(f"{shown}: {n} is {info.file_size} bytes, too large for a signature; skipped")
                    continue
                from_pkcs7(shown, z.read(n), artifact, "code", res, note=f"v1 signature ({n})")
    except (zipfile.BadZipFile, OSError, KeyError):
        if artifact != "apk":
            res.notes.append(f"{shown}: could not be read as a zip")
            return
    if block:
        for d in leaf_certs(certs_in_blob(block)):
            found = True
            res.signers.append(signer_from_cert(shown, d, "apk", "code", "v2/v3 signature"))
    res.unsigned += not found


def scan_pe(path, shown, res: SigningScan) -> None:
    with open(path, "rb") as f:
        head = f.read(4096)
        if head[:2] != b"MZ":
            return
        pe = struct.unpack("<I", head[0x3C:0x40])[0]
        if head[pe:pe + 4] != b"PE\x00\x00":
            return
        opt = pe + 24
        magic = struct.unpack("<H", head[opt:opt + 2])[0]
        dd = opt + (96 if magic == 0x10B else 112)          # data directories: PE32 / PE32+
        sec_off, sec_size = struct.unpack("<II", head[dd + 32:dd + 40])   # entry 4: security
        if not sec_off or not sec_size:
            res.unsigned += 1
            return
        f.seek(sec_off)
        blob = f.read(min(sec_size, 2_000_000))
    i = 0
    while i + 8 <= len(blob):
        length, _, ctype = struct.unpack("<IHH", blob[i:i + 8])
        if length < 8:
            break
        if ctype == 2:                                     # WIN_CERT_TYPE_PKCS_SIGNED_DATA
            from_pkcs7(shown, blob[i + 8:i + length], "pe", "code", res, "Authenticode")
        i += (length + 7) & ~7


def scan_pdf(path, shown, res: SigningScan, data: bytes) -> None:
    if b"/ByteRange" not in data:
        return
    for m in re.finditer(rb"/Contents\s*<([0-9A-Fa-f\s]+)>", data):
        hexs = re.sub(rb"\s", b"", m.group(1)).rstrip(b"0")
        if len(hexs) < 200:
            continue
        if len(hexs) % 2:
            hexs += b"0"
        der = bytes.fromhex(hexs.decode())
        try:
            t = x509.read(der)
            der = der[:t.end]
        except x509.DerError:
            continue
        from_pkcs7(shown, der, "pdf", "document", res, "PDF signature")


def scan_smime(path, shown, res: SigningScan, data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    if data[:1] == b"\x30":                          # a bare .p7s/.p7m next to a file: a detached file signature
        from_pkcs7(shown, data, "cms", "code", res, "detached CMS signature")
        return
    if not re.search(r"^Content-Type:", text, re.M | re.I):
        for label, der, _ in x509.pem_blocks(text):
            if label in ("PKCS7", "CMS"):
                from_pkcs7(shown, der, "cms", "code", res, "detached CMS signature")
        return
    for m in re.finditer(r"application/(?:x-)?pkcs7-(?:signature|mime)[^\n]*\n(?:[^\n]+\n)*?\n([A-Za-z0-9+/=\r\n]+?)(?:\n--|\Z)", text, re.I):
        try:
            der = base64.b64decode(re.sub(r"\s", "", m.group(1)))
        except ValueError:
            continue
        from_pkcs7(shown, der, "smime", "email", res, "S/MIME signature")


SAML_NS = {"md": "urn:oasis:names:tc:SAML:2.0:metadata", "ds": "http://www.w3.org/2000/09/xmldsig#"}


def scan_saml(shown, text: str, res: SigningScan) -> bool:
    if "EntityDescriptor" not in text:
        return False
    try:
        root = ET.fromstring(text.encode("utf-8"))
    except ET.ParseError:
        res.notes.append(f"{shown}: SAML metadata is not well-formed XML")
        return True
    for ent in root.iter("{%s}EntityDescriptor" % SAML_NS["md"]):
        eid = ent.get("entityID", "?")
        found: dict = {}                                   # one row per certificate, with every role and use it has
        for role in ent:
            tag = role.tag.split("}")[-1].replace("Descriptor", "")
            for kd in role.findall("md:KeyDescriptor", SAML_NS):
                use = kd.get("use", "signing+encryption")
                for xc in kd.iter("{%s}X509Certificate" % SAML_NS["ds"]):
                    try:
                        der = base64.b64decode(re.sub(r"\s", "", xc.text or ""))
                    except ValueError:
                        continue
                    found.setdefault(der, set()).add(f"{tag} {use}")
        for der, roles in found.items():
            try:
                res.signers.append(signer_from_cert(shown, der, "saml", "saml", f"{eid}: " + ", ".join(sorted(roles))))
            except (x509.DerError, ValueError, IndexError):
                res.notes.append(f"{shown}: a certificate in {eid} could not be read")
    return True


def scan_sigstore(shown, text: str, res: SigningScan) -> None:
    try:
        doc = json.loads(text)
    except ValueError:
        return
    vm = doc.get("verificationMaterial") or {}
    raws = []
    if (vm.get("certificate") or {}).get("rawBytes"):
        raws.append(vm["certificate"]["rawBytes"])
    raws += [c.get("rawBytes") for c in (vm.get("x509CertificateChain") or {}).get("certificates") or [] if c.get("rawBytes")]
    for d in leaf_certs([base64.b64decode(r) for r in raws]):
        res.signers.append(signer_from_cert(shown, d, "sigstore", "container", "Sigstore bundle"))
    if vm.get("publicKey") and not raws:
        res.signers.append(Signer(shown, "sigstore", "container", "public key (see the key hint)", C.UNKNOWN,
                                  note=f"hint {vm['publicKey'].get('hint', '?')}"))


EKU_PURPOSE = {"codeSigning": "code", "emailProtection": "email", "documentSigning": "document", "timeStamping": "timestamp"}


def scan_cert_file(path, shown, res: SigningScan, data: bytes) -> None:
    """Certificates and keys whose purpose says signing, cosign keys, and PGP keys."""
    text = data.decode("utf-8", "replace")
    if "SIGSTORE PRIVATE KEY" in text or "COSIGN PRIVATE KEY" in text:
        res.signers.append(Signer(shown, "cosign", "container", "ECDSA P-256 (cosign default; encrypted, not read)",
                                  C.CLASSICAL, note="cosign private key"))
        return
    base = os.path.basename(path).lower()
    for label, der, _ in x509.pem_blocks(text) if "-----BEGIN" in text else []:
        try:
            if label == "PUBLIC KEY" and ("cosign" in base or "sigstore" in base):
                k = x509.spki(x509.read(der))
                res.signers.append(Signer(shown, "cosign", "container", k.label, k.category, note="cosign public key"))
            elif label == "PUBLIC KEY" and path.startswith(REPO_KEY_DIRS):
                k = x509.spki(x509.read(der))
                res.signers.append(Signer(shown, "package-repo", "package", k.label, k.category, note="repository key"))
            elif label in ("CERTIFICATE", "TRUSTED CERTIFICATE"):
                c = x509.parse_cert(der)
                purposes = [EKU_PURPOSE[e] for e in c.eku if e in EKU_PURPOSE]
                if purposes and not c.is_ca:
                    res.signers.append(signer_from_cert(shown, der, "certificate", purposes[0],
                                                        "EKU " + ", ".join(e for e in c.eku if e in EKU_PURPOSE)))
        except (x509.DerError, IndexError, ValueError):
            continue
    if "-----BEGIN PGP " in text or data[:1] in (b"\x99", b"\x98", b"\xc6"):
        inv = inventory.InventoryScan(shown, "files")
        inventory.analyze_file(path, data, inv, None, display=shown, check_perms=False)
        for i in inv.items:
            if i.container == "pgp" and "subkey" not in i.what:
                res.signers.append(Signer(shown, "pgp", "package" if res.root in REPO_KEY_DIRS or "keyring" in shown
                                          or "rpm-gpg" in shown else "code", i.label, i.category, i.subject, note=i.what))


def scan_file(path, shown, res: SigningScan) -> None:
    ext = os.path.splitext(path)[1].lower()
    try:
        size = os.path.getsize(path)
    except OSError:
        return
    if ext in (".jar", ".war", ".ear", ".apk", ".aab"):
        res.artifacts_seen += 1
        scan_zip(path, shown, res)
        return
    if ext in (".exe", ".dll", ".sys", ".ocx", ".efi", ".scr"):
        res.artifacts_seen += 1
        scan_pe(path, shown, res)
        return
    if size > 50_000_000:
        return
    with open(path, "rb") as f:
        data = f.read()
    if ext == ".pdf":
        res.artifacts_seen += 1
        scan_pdf(path, shown, res, data)
    elif ext in (".p7s", ".p7m", ".eml", ".p7b") or b"application/pkcs7-signature" in data[:200_000] \
            or b"application/x-pkcs7-signature" in data[:200_000]:
        res.artifacts_seen += 1
        scan_smime(path, shown, res, data)
    elif ext == ".xml" or (ext == "" and b"EntityDescriptor" in data[:4096]):
        if b"EntityDescriptor" in data:
            res.artifacts_seen += 1
            scan_saml(shown, data.decode("utf-8", "replace"), res)
    elif ext == ".json" or path.endswith((".sigstore", ".sigstore.json")):
        if b"verificationMaterial" in data:
            res.artifacts_seen += 1
            scan_sigstore(shown, data.decode("utf-8", "replace"), res)
    elif ext in (".pem", ".crt", ".cer", ".pub", ".key", ".asc", ".gpg", ".pgp", ".der") or "cosign" in os.path.basename(path):
        if ext == ".der" or ext == ".cer" and data[:1] == b"\x30":
            data = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(data) + b"-----END CERTIFICATE-----\n"
        scan_cert_file(path, shown, res, data)


def walk(root):
    if os.path.isfile(root):
        yield root
        return
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            yield os.path.join(d, f)


def fetch_saml(url: str, timeout: float, res: SigningScan) -> None:
    if not url.startswith("https://") and not re.match(r"http://(localhost|127\.0\.0\.1)(:\d+)?/", url):
        res.error, res.error_detail = "unexpected", "saml: needs an https:// URL"
        return
    req = urllib.request.Request(url, headers={"User-Agent": "pq-scan", "Accept": "application/samlmetadata+xml, application/xml"})
    try:
        with jwks.urlopen(req, timeout=timeout) as r:
            text = r.read(5_000_000).decode("utf-8", "replace")
    except OSError as e:
        res.error, res.error_detail = "connect", f"{url}: {e}"
        return
    if not scan_saml(url, text, res):
        res.error, res.error_detail = "unexpected", f"{url}: not SAML metadata"


def scan(t, timeout: float = 15.0) -> SigningScan:
    res = SigningScan(target=t.label, scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    if t.kind == "saml":
        res.root = t.host
        fetch_saml(t.host, timeout, res)
        return res
    roots = [os.path.abspath(os.path.expanduser(t.host))] if t.host else [d for d in REPO_KEY_DIRS if os.path.isdir(d)]
    if t.host and not os.path.exists(roots[0]):
        res.error, res.error_detail = "unexpected", f"{roots[0]}: no such file or folder"
        return res
    if not roots:
        res.notes.append("no package repository key folders found (apt or rpm)")
    seen, real = 0, set()
    for root in roots:
        res.root = root if t.host else "package repository keys"
        for path in walk(root):
            seen += 1
            if seen > MAX_FILES:
                res.notes.append(f"stopped after {MAX_FILES} files")
                break
            if os.path.islink(path) and not os.path.exists(path):
                continue
            key = os.path.realpath(path)
            if not t.host:                                    # the same key file under several repository folders
                try:
                    with open(path, "rb") as f:
                        key = f.read(1_000_000)
                except OSError:
                    continue
            if key in real:
                continue
            real.add(key)
            shown = os.path.relpath(path, root) if os.path.isdir(root) else os.path.basename(path)
            try:
                scan_file(path, shown, res)
            except (OSError, struct.error, ValueError) as e:
                res.notes.append(f"{path}: {e.__class__.__name__}")
    if not t.host:
        for s in res.signers:
            s.purpose = "package"
            s.artifact = "package-repo"
    return res
