"""Phase 6: cloud key management, managed certificates, live TLS policies, and PKCS#11 HSMs.

Targets:
    aws: / aws:REGION[,REGION] / aws:all     AWS KMS, ACM, ELB listeners, CloudFront, Secrets Manager names
    azure: / azure:SUBSCRIPTION              Key Vault keys, certificates and secret content types, Application Gateways
    gcp: / gcp:PROJECT                       Cloud KMS, SSL certificates, Certificate Manager, SSL policies, Secret Manager names
    pkcs11:/path/to/module.so                public objects on every token (no login)

Read-only: only list/describe/show/get calls, through the provider's own CLI and its existing
login. Secret values are never read: key material in secret managers is recognised from names,
descriptions and content types. CLI prompts are disabled, so nothing can offer to enable an API.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import classify as C
from . import x509

MAX_OBJECTS = 2000
KEYWORDS = re.compile(r"(private[-_ ]?key|signing|\bkey\b|[-_]key\b|\bpem\b|\.pem|cert|tls|ssl|jwk|keystore|p12|pfx|rsa|ecdsa)", re.I)
CLI_ENV = {"CLOUDSDK_CORE_DISABLE_PROMPTS": "1", "AWS_PAGER": "", "AZURE_CORE_NO_COLOR": "1",
           "AZURE_CORE_ONLY_SHOW_ERRORS": "1"}


@dataclass
class CloudItem:
    provider: str               # aws | azure | gcp | pkcs11
    service: str                # kms, acm, elb, cloudfront, secrets, keyvault, appgw, ssl-policy, certificate-manager, hsm
    where: str                  # region, vault, location, slot
    name: str
    kind: str                   # key | certificate | tls-policy | secret | object
    label: str = ""             # RSA 2048, ECDSA P-256, ML-DSA-65, symmetric, policy name ...
    category: str = C.UNKNOWN
    usage: str = ""
    not_after: str = ""
    in_use: bool | None = None
    legacy_tls: bool = False    # a TLS policy that allows TLS 1.0/1.1
    pq_policy: bool | None = None
    note: str = ""


@dataclass
class CloudScan:
    target: str
    provider: str
    kind: str = "cloud"
    scope: str = ""             # regions / subscription / project / module
    items: list = field(default_factory=list)
    calls: int = 0
    denied: list = field(default_factory=list)      # calls that failed (permissions, other errors)
    off: list = field(default_factory=list)         # services not enabled in the project or account
    notes: list = field(default_factory=list)
    error: str | None = None
    error_detail: str | None = None
    scanned_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class CliError(Exception):
    def __init__(self, msg: str, reason: str = "other"):
        super().__init__(msg)
        self.reason = reason       # off (API or service not enabled, billing off) | denied | other


OFF = re.compile(r"SERVICE_DISABLED|BILLING_DISABLED|has not been used in project|API .{0,40}is disabled|OptInRequired|"
                 r"SubscriptionRequired|not subscribed|MissingSubscriptionRegistration|is not registered to use", re.I)
DENIED = re.compile(r"PERMISSION_DENIED|AccessDenied|UnauthorizedOperation|AuthorizationFailed|Forbidden|not authorized|"
                    r"does not have .{0,40}permission", re.I)


def _reason(err: str) -> tuple[str, str]:
    if OFF.search(err):
        return "off", "billing is off" if "BILLING_DISABLED" in err else "not enabled"
    if DENIED.search(err):
        return "denied", "permission denied"
    lines = [x.strip() for x in err.splitlines() if x.strip()]
    first = next((x for x in lines if x.startswith(("ERROR", "An error occurred", "error"))), lines[-1] if lines else "failed")
    return "other", first[:200]


def cli(res: CloudScan, args: list[str], timeout: float = 90, as_json: bool = True):
    exe = shutil.which(args[0])
    if not exe:
        raise CliError(f"{args[0]} not found")
    res.calls += 1
    try:
        p = subprocess.run([exe, *args[1:]], capture_output=True, text=True, timeout=timeout,
                           env=dict(os.environ, **CLI_ENV), stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise CliError(f"{' '.join(args[:3])}: timed out")
    if p.returncode != 0:
        reason, msg = _reason(p.stderr)
        raise CliError(msg, reason)
    if not as_json:
        return p.stdout
    try:
        return json.loads(p.stdout or "null")
    except ValueError:
        raise CliError(f"{' '.join(args[:3])}: not JSON")


def _record(res: CloudScan, what: str, e: CliError) -> None:
    service = re.sub(r"\s*\(.*\)$", "", what)
    if e.reason == "off":                             # nothing can be there: a fact, not a failure
        line = f"{SERVICE_NAMES.get(service.split()[0], service.split()[0])} ({e})"
        if line not in res.off:
            res.off.append(line)
    elif f"{what}: {e}" not in res.denied:
        res.denied.append(f"{what}: {e}")


def _try(res: CloudScan, what: str, fn, *a):
    try:
        return fn(*a)
    except CliError as e:
        _record(res, what, e)
        return None


SERVICE_NAMES = {"kms": "KMS", "acm": "ACM", "elbv2": "load balancers", "secretsmanager": "Secrets Manager",
                 "cloudfront": "CloudFront", "compute": "Compute Engine (certificates, SSL policies)",
                 "certificate-manager": "Certificate Manager", "secrets": "Secret Manager", "keyvault": "Key Vault",
                 "network": "Application Gateway"}


def _iso(s) -> str:
    if not s:
        return ""
    if isinstance(s, (int, float)):
        return datetime.fromtimestamp(s, timezone.utc).strftime("%Y-%m-%d")
    return str(s)[:10]


def _cat(label: str) -> str:
    u = label.upper().replace("_", "-")
    if re.search(r"ML-DSA|SLH-DSA|ML-KEM|MLKEM|MLDSA", u):
        return C.PQ
    if re.search(r"RSA|EC|ECDSA|P-256|P-384|P-521|SECP|SM2|ED25519|DSA", u):
        return C.CLASSICAL
    return C.UNKNOWN


# ---------------------------------------------------------------- AWS

AWS_KEYSPEC = {"RSA_2048": "RSA 2048", "RSA_3072": "RSA 3072", "RSA_4096": "RSA 4096", "ECC_NIST_P256": "ECDSA P-256",
               "ECC_NIST_P384": "ECDSA P-384", "ECC_NIST_P521": "ECDSA P-521", "ECC_SECG_P256K1": "ECDSA secp256k1",
               "SM2": "SM2", "ML_DSA_44": "ML-DSA-44", "ML_DSA_65": "ML-DSA-65", "ML_DSA_87": "ML-DSA-87"}
AWS_LEGACY_POLICIES = re.compile(r"ELBSecurityPolicy-(2015-05|2016-08|TLS-1-0-|TLS-1-1-|FS-2018-06|FS-1-1-)")
CLOUDFRONT_LEGACY = {"SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"}


def scan_aws(res: CloudScan, regions_arg: str) -> None:
    if regions_arg == "all":
        out = cli(res, ["aws", "ec2", "describe-regions", "--query", "Regions[].RegionName", "--output", "json"])
        regions = sorted(out or [])
    elif regions_arg:
        regions = [r.strip() for r in regions_arg.split(",") if r.strip()]
    else:
        r = cli(res, ["aws", "configure", "get", "region"], as_json=False).strip()
        if not r:
            raise CliError("no default region: use aws:REGION, aws:eu-west-1,us-east-1 or aws:all")
        regions = [r]
    res.scope = ", ".join(regions)
    ident = cli(res, ["aws", "sts", "get-caller-identity", "--output", "json"])
    res.notes.append(f"account {ident.get('Account', '?')}")

    def region(rg):
        items = []
        keys = _try(res, f"kms list-keys ({rg})", cli, res, ["aws", "kms", "list-keys", "--region", rg, "--output", "json"]) or {}
        sym = 0
        for k in (keys.get("Keys") or [])[:MAX_OBJECTS]:
            d = _try(res, f"kms describe-key ({rg})", cli, res, ["aws", "kms", "describe-key", "--key-id", k["KeyId"],
                                                                  "--region", rg, "--output", "json"])
            md = (d or {}).get("KeyMetadata") or {}
            spec = md.get("KeySpec") or md.get("CustomerMasterKeySpec") or ""
            if not spec or spec.startswith(("SYMMETRIC", "HMAC")):
                sym += 1
                continue
            label = AWS_KEYSPEC.get(spec, spec)
            items.append(CloudItem("aws", "kms", rg, md.get("Description") or md.get("KeyId", k["KeyId"]), "key", label,
                                   _cat(label), usage=md.get("KeyUsage", ""), note=md.get("KeyState", "")
                                   if md.get("KeyState") not in (None, "Enabled") else ""))
        if sym:
            res.notes.append(f"{rg}: {sym} symmetric or HMAC KMS key(s) (AES-256 or HMAC; not at quantum risk)")
        certs = _try(res, f"acm list-certificates ({rg})", cli, res, [
            "aws", "acm", "list-certificates", "--region", rg, "--output", "json", "--includes",
            "keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"]) or {}
        for c in (certs.get("CertificateSummaryList") or [])[:MAX_OBJECTS]:
            alg = (c.get("KeyAlgorithm") or "").replace("EC-prime256v1", "ECDSA P-256").replace("EC-secp384r1", "ECDSA P-384") \
                .replace("EC-secp521r1", "ECDSA P-521").replace("RSA-", "RSA ")
            items.append(CloudItem("aws", "acm", rg, c.get("DomainName", "?"), "certificate", alg or "unknown", _cat(alg),
                                   usage=c.get("Type", ""), not_after=_iso(c.get("NotAfter")), in_use=c.get("InUse")))
        lbs = _try(res, f"elbv2 describe-load-balancers ({rg})", cli, res, ["aws", "elbv2", "describe-load-balancers",
                                                                             "--region", rg, "--output", "json"]) or {}
        for lb in (lbs.get("LoadBalancers") or [])[:MAX_OBJECTS]:
            ls = _try(res, f"elbv2 describe-listeners ({rg})", cli, res, ["aws", "elbv2", "describe-listeners", "--load-balancer-arn",
                                                                          lb["LoadBalancerArn"], "--region", rg, "--output", "json"]) or {}
            for listener in ls.get("Listeners") or []:
                pol = listener.get("SslPolicy")
                if not pol:
                    continue
                items.append(CloudItem("aws", "elb", rg, f"{lb.get('LoadBalancerName')}:{listener.get('Port')}", "tls-policy", pol,
                                       C.HYBRID if "PQ" in pol.upper() else C.CLASSICAL, usage=listener.get("Protocol", ""),
                                       legacy_tls=bool(AWS_LEGACY_POLICIES.search(pol)), pq_policy="PQ" in pol.upper()))
        secrets = _try(res, f"secretsmanager list-secrets ({rg})", cli, res, ["aws", "secretsmanager", "list-secrets", "--region",
                                                                              rg, "--output", "json"]) or {}
        for sct in (secrets.get("SecretList") or [])[:MAX_OBJECTS]:
            text = " ".join([sct.get("Name", ""), sct.get("Description", "")] + [f"{t.get('Key')}={t.get('Value')}" for t in sct.get("Tags") or []])
            if KEYWORDS.search(text):
                items.append(CloudItem("aws", "secrets", rg, sct.get("Name", "?"), "secret", "name suggests key material",
                                       note="value not read"))
        return items

    with ThreadPoolExecutor(max_workers=min(8, len(regions))) as ex:
        for items in ex.map(region, regions):
            res.items += items
    dists = _try(res, "cloudfront list-distributions", cli, res, ["aws", "cloudfront", "list-distributions", "--output", "json"]) or {}
    for d in ((dists.get("DistributionList") or {}).get("Items") or [])[:MAX_OBJECTS]:
        vc = d.get("ViewerCertificate") or {}
        mpv = vc.get("MinimumProtocolVersion", "")
        if vc.get("CloudFrontDefaultCertificate"):
            continue
        res.items.append(CloudItem("aws", "cloudfront", "global", f"{d.get('Id')} ({d.get('DomainName')})", "tls-policy", mpv,
                                   C.UNKNOWN, legacy_tls=mpv in CLOUDFRONT_LEGACY,
                                   note="CloudFront chooses the key exchange itself; check it with pq-scan against the domain"))


# ---------------------------------------------------------------- Azure

def _b64url_bits(n: str) -> int | None:
    try:
        raw = base64.urlsafe_b64decode(n + "=" * (-len(n) % 4)).lstrip(b"\x00")
        return (len(raw) - 1) * 8 + raw[0].bit_length() if raw else None
    except ValueError:
        return None


AZ_LEGACY = re.compile(r"AppGwSslPolicy2015|AppGwSslPolicy20170401$|TLSv1_0|TLSv1_1", re.I)


def scan_azure(res: CloudScan, subscription: str) -> None:
    sub = ["--subscription", subscription] if subscription else []
    acct = cli(res, ["az", "account", "show", "--output", "json", *sub])
    res.scope = f"subscription {acct.get('name', '?')} ({acct.get('id', '?')})"
    vaults = cli(res, ["az", "keyvault", "list", "--output", "json", *sub]) or []

    def vault(v):
        name, items = v.get("name"), []
        keys = _try(res, f"keyvault key list ({name})", cli, res, ["az", "keyvault", "key", "list", "--vault-name", name,
                                                                   "--output", "json", *sub]) or []
        for k in keys[:MAX_OBJECTS]:
            if k.get("managed"):                          # the key behind a certificate: reported with the certificate
                continue
            d = _try(res, f"keyvault key show ({name})", cli, res, ["az", "keyvault", "key", "show", "--id", k["kid"],
                                                                    "--output", "json", *sub]) or {}
            jwk = d.get("key") or {}
            kty = (jwk.get("kty") or "").replace("-HSM", "")
            if kty == "RSA":
                label = f"RSA {_b64url_bits(jwk.get('n', '')) or '?'}"
            elif kty == "EC":
                label = f"ECDSA {jwk.get('crv') or '?'}"
            elif kty in ("oct",):
                continue
            else:
                label = kty or "unknown"
            hsm = "-HSM" in (jwk.get("kty") or "")
            items.append(CloudItem("azure", "keyvault", name, k.get("name") or k["kid"].rsplit("/", 1)[-1], "key", label,
                                   _cat(label), usage=",".join(jwk.get("keyOps") or []),
                                   not_after=_iso((d.get("attributes") or {}).get("expires")), note="HSM-backed" if hsm else ""))
        certs = _try(res, f"keyvault certificate list ({name})", cli, res, ["az", "keyvault", "certificate", "list", "--vault-name",
                                                                             name, "--output", "json", *sub]) or []
        for c in certs[:MAX_OBJECTS]:
            d = _try(res, f"keyvault certificate show ({name})", cli, res, ["az", "keyvault", "certificate", "show", "--vault-name",
                                                                             name, "--name", c["name"], "--output", "json", *sub]) or {}
            label, after, subject = "unknown", _iso((c.get("attributes") or {}).get("expires")), ""
            if d.get("cer"):
                try:
                    info = x509.parse_cert(base64.b64decode(d["cer"]))
                    label, after, subject = info.key.label, _iso(info.not_after.isoformat() if info.not_after else ""), info.subject
                except (x509.DerError, ValueError, IndexError):
                    pass
            else:
                kp = (d.get("policy") or {}).get("keyProperties") or {}
                if kp.get("keyType"):
                    label = f"RSA {kp.get('keySize')}" if kp["keyType"].startswith("RSA") else f"ECDSA {kp.get('curve')}"
            items.append(CloudItem("azure", "keyvault", name, c["name"], "certificate", label, _cat(label),
                                   not_after=after, note=x509.common_name(subject) if subject else ""))
        secrets = _try(res, f"keyvault secret list ({name})", cli, res, ["az", "keyvault", "secret", "list", "--vault-name", name,
                                                                         "--output", "json", *sub]) or []
        for sct in secrets[:MAX_OBJECTS]:
            ct = (sct.get("contentType") or "")
            if sct.get("managed"):
                continue
            if re.search(r"pkcs12|pem|x509|jwk|key", ct, re.I) or KEYWORDS.search(sct.get("name", "")):
                items.append(CloudItem("azure", "secrets", name, sct.get("name", "?"), "secret", ct or "name suggests key material",
                                       note="value not read"))
        return items

    with ThreadPoolExecutor(max_workers=6) as ex:
        for items in ex.map(vault, vaults[:200]):
            res.items += items
    gws = _try(res, "network application-gateway list", cli, res, ["az", "network", "application-gateway", "list",
                                                                    "--output", "json", *sub]) or []
    for gw in gws:
        sp = gw.get("sslPolicy") or {}
        pol = sp.get("policyName") or sp.get("minProtocolVersion") or ("default" if not sp else sp.get("policyType", "custom"))
        res.items.append(CloudItem("azure", "appgw", gw.get("location", "?"), gw.get("name", "?"), "tls-policy", pol,
                                   C.CLASSICAL, legacy_tls=bool(AZ_LEGACY.search(pol or "")) or pol == "default",
                                   note="the default policy allows TLS 1.0 on older gateways" if pol == "default" else ""))


# ---------------------------------------------------------------- Google Cloud

def gcp_label(alg: str) -> str:
    a = alg.upper()
    m = re.search(r"RSA_\w*?_(\d{4})", a)
    if m:
        return f"RSA {m.group(1)}"
    m = re.search(r"EC_SIGN_(P256|P384|SECP256K1)", a)
    if m:
        return {"P256": "ECDSA P-256", "P384": "ECDSA P-384", "SECP256K1": "ECDSA secp256k1"}[m.group(1)]
    if "ED25519" in a:
        return "Ed25519"
    m = re.search(r"(ML_DSA_\d+|SLH_DSA_[\w]+|ML_KEM_\d+)", a)
    if m:
        return m.group(1).replace("_", "-", 2) if m.group(1).startswith(("ML_DSA", "ML_KEM")) else m.group(1).replace("_", "-")
    if "X_WING" in a or "XWING" in a:
        return "X-Wing (ML-KEM-768 + X25519)"
    return alg


def scan_gcp(res: CloudScan, project: str) -> None:
    if not project:
        project = cli(res, ["gcloud", "config", "get-value", "project"], as_json=False).strip()
        if not project or project == "(unset)":
            raise CliError("no project: use gcp:PROJECT_ID, or gcloud config set project")
    res.scope = f"project {project}"
    base = ["--project", project, "--format", "json"]
    locs = _try(res, "kms locations list", cli, res, ["gcloud", "kms", "locations", "list", *base]) or []
    try:                                              # one probe first: a disabled API fails the same way in every location
        cli(res, ["gcloud", "kms", "keyrings", "list", "--location", "global", *base])
    except CliError as e:
        if e.reason != "other":
            _record(res, "kms keyrings list", e)
            locs = []

    def location(loc):
        lid, items = loc.get("locationId"), []
        rings = _try(res, f"kms keyrings list ({lid})", cli, res, ["gcloud", "kms", "keyrings", "list", "--location", lid, *base]) or []
        for ring in rings:
            keys = _try(res, f"kms keys list ({lid})", cli, res, ["gcloud", "kms", "keys", "list", "--keyring", ring["name"],
                                                                  "--location", lid, *base]) or []
            for k in keys[:MAX_OBJECTS]:
                purpose = k.get("purpose", "")
                alg = (k.get("versionTemplate") or {}).get("algorithm", "")
                if purpose in ("ENCRYPT_DECRYPT", "MAC", "RAW_ENCRYPT_DECRYPT") or alg.startswith(("GOOGLE_SYMMETRIC", "HMAC", "AES")):
                    continue
                label = gcp_label(alg)
                items.append(CloudItem("gcp", "kms", lid, k["name"].rsplit("/", 1)[-1], "key", label, _cat(label),
                                       usage=purpose, note=(k.get("versionTemplate") or {}).get("protectionLevel", "")))
        return items

    with ThreadPoolExecutor(max_workers=8) as ex:
        for items in ex.map(location, locs):
            res.items += items

    def pem_item(service, where, name, pem, extra=""):
        blocks = x509.pem_blocks(pem or "")
        if not blocks:
            return CloudItem("gcp", service, where, name, "certificate", "pending (no certificate yet)", C.UNKNOWN, note=extra)
        info = x509.parse_cert(blocks[0][1])
        return CloudItem("gcp", service, where, name, "certificate", info.key.label, info.key.category,
                         not_after=_iso(info.not_after.isoformat() if info.not_after else ""), note=extra)

    for c in _try(res, "compute ssl-certificates list", cli, res, ["gcloud", "compute", "ssl-certificates", "list", *base]) or []:
        res.items.append(pem_item("ssl-certificate", "global" if not c.get("region") else c["region"].rsplit("/", 1)[-1],
                                  c.get("name", "?"), c.get("certificate"), c.get("type", "")))
    for c in _try(res, "certificate-manager certificates list", cli, res,
                  ["gcloud", "certificate-manager", "certificates", "list", "--location", "-", *base]) or []:
        res.items.append(pem_item("certificate-manager", c.get("name", "?").split("/")[3] if c.get("name", "").count("/") > 3 else "?",
                                  c.get("name", "?").rsplit("/", 1)[-1], c.get("pemCertificate"),
                                  "managed" if c.get("managed") else "self-managed"))
    for p in _try(res, "compute ssl-policies list", cli, res, ["gcloud", "compute", "ssl-policies", "list", *base]) or []:
        mtv, prof = p.get("minTlsVersion", "TLS_1_0"), p.get("profile", "COMPATIBLE")
        res.items.append(CloudItem("gcp", "ssl-policy", "global", p.get("name", "?"), "tls-policy", f"{prof}, min {mtv}",
                                   C.CLASSICAL, legacy_tls=mtv in ("TLS_1_0", "TLS_1_1"),
                                   note="Google's load balancers choose the key exchange; check it with pq-scan against the domain"))
    for sct in _try(res, "secrets list", cli, res, ["gcloud", "secrets", "list", *base]) or []:
        name = sct.get("name", "").rsplit("/", 1)[-1]
        if KEYWORDS.search(name + " " + " ".join(f"{k}={v}" for k, v in (sct.get("labels") or {}).items())):
            res.items.append(CloudItem("gcp", "secrets", "global", name, "secret", "name suggests key material", note="value not read"))


# ---------------------------------------------------------------- PKCS#11

def scan_pkcs11(res: CloudScan, module: str) -> None:
    tool = shutil.which("pkcs11-tool")
    if not tool:
        raise CliError("pkcs11-tool not found (install OpenSC)")
    module = os.path.expanduser(module)
    if not os.path.isfile(module):
        raise CliError(f"{module}: no such PKCS#11 module")
    res.scope = module
    slots = cli(res, ["pkcs11-tool", "--module", module, "--list-token-slots"], as_json=False)
    ids, labels = [], {}
    for blk in re.split(r"\n(?=Slot \d+)", slots):
        m = re.match(r"Slot \d+ \(0x([0-9a-f]+)\)", blk)
        if not m or "uninitialized" in blk or "(empty)" in blk.splitlines()[0]:
            continue
        ids.append(m.group(1))
        labels[m.group(1)] = (re.search(r"token label\s*:\s*(.*)", blk) or [None, ""])[1]
    if not ids:
        res.notes.append("no tokens present")
    for sid in ids:
        out = _try(res, f"list-objects slot 0x{sid}", cli, res, ["pkcs11-tool", "--module", module, "--slot", str(int(sid, 16)),
                                                                  "--list-objects"], 60, False) or ""
        where = f"slot 0x{sid} ({labels.get(sid, '').strip()})"
        for block in re.split(r"\n(?=\S)", out):
            head = block.splitlines()[0] if block.strip() else ""
            m = re.match(r"(Public Key|Private Key|Certificate|Secret Key) Object;?\s*(.*)", head)
            if not m:
                continue
            kind, rest = m.group(1), m.group(2)
            lab = (re.search(r"label:\s*(.*)", block) or [None, ""])[1].strip()
            if kind == "Secret Key":
                continue
            if kind == "Certificate":
                subj = (re.search(r"subject:\s*DN:\s*(.*)", block) or [None, ""])[1].strip()
                oid_ = (re.search(r"ID:\s*([0-9a-fA-F]+)", block) or [None, ""])[1]
                label, cat, after = "unknown", C.UNKNOWN, ""
                if oid_:                                   # certificates are public objects: read and parse
                    try:
                        p = subprocess.run([tool, "--module", module, "--slot", str(int(sid, 16)), "--read-object",
                                            "--type", "cert", "--id", oid_], capture_output=True, timeout=60)
                        res.calls += 1
                        info = x509.parse_cert(p.stdout)
                        label, cat = info.key.label, info.key.category
                        after = _iso(info.not_after.isoformat() if info.not_after else "")
                    except (subprocess.TimeoutExpired, OSError, x509.DerError, ValueError, IndexError):
                        pass
                res.items.append(CloudItem("pkcs11", "hsm", where, lab or subj or "?", "certificate", label, cat,
                                           not_after=after, note=subj))
                continue
            label = "unknown"
            mr = re.search(r"RSA\s+(\d+)\s+bits", rest)
            if mr:
                label = f"RSA {mr.group(1)}"
            elif rest.startswith("EC"):
                curve = re.search(r"EC_PARAMS:\s*\S+\s*\(OID\s*([\d.]+)\)", block) or re.search(r"(\d+)\s+bits", rest)
                if curve and "." in curve.group(1):
                    label = f"ECDSA {x509.CURVES.get(curve.group(1), (curve.group(1), 0))[0]}"
                else:
                    label = f"ECDSA {curve.group(1)}-bit" if curve else "ECDSA"
            elif re.search(r"ML-?DSA|ML-?KEM|SLH-?DSA", rest, re.I):
                label = re.search(r"(ML-?DSA[-\d]*|ML-?KEM[-\d]*|SLH-?DSA[\w-]*)", rest, re.I).group(1).upper()
            elif rest:
                label = rest.split()[0]
            usage = (re.search(r"Usage:\s*(.*)", block) or [None, ""])[1]
            res.items.append(CloudItem("pkcs11", "hsm", where, lab or "?", "key", label, _cat(label),
                                       usage="sign" if "verify" in usage else "decrypt" if "encrypt" in usage else ""))
    res.notes.append("listed without logging in: only public objects are visible on most tokens")


# ---------------------------------------------------------------- entry point

def scan(t, timeout: float = 15.0) -> CloudScan:
    res = CloudScan(target=t.label, provider=t.kind, kind=t.kind, scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    try:
        {"aws": scan_aws, "azure": scan_azure, "gcp": scan_gcp, "pkcs11": scan_pkcs11}[t.kind](res, t.host)
    except CliError as e:
        res.error, res.error_detail = "unexpected", str(e)
    return res
