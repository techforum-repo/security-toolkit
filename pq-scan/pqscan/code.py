"""Phase 5: code, dependencies and config in a repository (target `code:PATH`).

Pattern-based and read-only: every hit is a file, a line and the matching snippet, so a person
can judge it. A line containing `pq-scan: ignore` is skipped; a `.pqscanignore` file at the root
lists path patterns (fnmatch, one per line) to skip.

What it looks at:
  source      classical key generation and agreement, pinned TLS groups, broken crypto, PQ use
  secrets     private keys and keystores in the tree, private JWKs, and private keys in git history
  deps        Dockerfile base images, go.mod, Java/.NET build files, SBOMs, PQ libraries in lockfiles
  config      nginx, Apache, HAProxy, Envoy, Traefik, Caddy, ingress-nginx, openssl.cnf, java.security,
              crypto-policies, Terraform/CloudFormation/Bicep TLS policies, IPsec, WireGuard, OpenVPN
"""
from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import inventory

MAX_FILE = 1_000_000
MAX_FILES = 200_000
MAX_HITS_PER_RULE_FILE = 20
SKIP_DIRS = {".git", ".pq-scan-baseline", ".hg", ".svn", "node_modules", "vendor", "third_party", "bower_components", ".venv", "venv",
             "env", "site-packages", "__pycache__", "dist", "build", "target", "out", ".gradle", ".idea", ".tox",
             ".mypy_cache", ".next", ".nuxt", "coverage", ".terraform", "Pods"}
LANG = {".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java",
        ".py": "python", ".go": "go", ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js",
        ".jsx": "js", ".cs": "cs", ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c",
        ".hh": "c", ".rs": "rust", ".php": "php"}
CONFIG_EXTS = {".conf", ".cfg", ".cnf", ".yaml", ".yml", ".toml", ".json", ".properties", ".tf", ".tfvars",
               ".bicep", ".tpl", ".ini", ".ovpn", ".xml", ".gradle", ".csproj", ".mod", ".lock", ".security"}
CONFIG_NAMES = {"caddyfile", "java.security", "haproxy.cfg", "config", "go.mod", "pom.xml", "build.gradle",
                "build.gradle.kts", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.toml",
                "cargo.lock", "requirements.txt", "pyproject.toml", "poetry.lock", "pipfile.lock", "conanfile.txt",
                "vcpkg.json", "go.sum", ".java-version", ".sdkmanrc", ".tool-versions", "global.json", "requirements-dev.txt"}
TEST_RE = re.compile(r"(^|/)(tests?|spec|__tests__|testdata|fixtures?|examples?|samples?)(/|$)|_test\.|\.test\.|\.spec\.|Test\.java$", re.I)


@dataclass
class Hit:
    rule: str
    path: str
    line: int
    what: str
    snippet: str = ""
    test: bool = False


@dataclass
class Dep:
    path: str
    line: int
    name: str
    version: str
    status: str            # no-pq | pq-api | pq-default | pq-lib | unknown
    note: str = ""


@dataclass
class CodeScan:
    target: str
    root: str
    kind: str = "code"
    hits: list = field(default_factory=list)
    deps: list = field(default_factory=list)
    languages: dict = field(default_factory=dict)
    files_seen: int = 0
    files_read: int = 0
    skipped_dirs: list = field(default_factory=list)
    git_history: str = ""          # "checked N commits" / "not a git repository" / "git not found"
    notes: list = field(default_factory=list)
    error: str | None = None
    error_detail: str | None = None
    scanned_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- value checks

def no_pq(v: str) -> bool:
    return not re.search(r"mlkem|ml-kem|ml_kem|kyber", v, re.I)


def weak_cipher_tokens(v: str) -> list[str]:
    bad = []
    for t in re.split(r"[:\s,]+", v.strip("'\" ")):
        if not t or t[0] in "!-+@" or t.upper() in ("HIGH", "DEFAULT", "ALL", "COMPLEMENTOFDEFAULT", "SECURE"):
            continue
        if re.search(r"RC4|3DES|DES-CBC|NULL|EXPORT|EXP-|^kRSA$|^RSA$|^aRSA$|MD5|^ADH|^AECDH|^aNULL|^eNULL", t, re.I) \
           or re.match(r"^(AES\d+|CAMELLIA\d+|SEED|IDEA|DES)-", t, re.I):          # static RSA key exchange
            bad.append(t)
    return bad


def apache_protocols(v: str) -> set:
    on: set = set()
    for t in v.split():
        sign, name = (t[0], t[1:]) if t[0] in "+-" else ("+", t)
        names = {"SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"} if name.lower() == "all" else {name}
        on = on - names if sign == "-" else on | names
    return on & {"SSLv3", "TLSv1", "TLSv1.1"}


# ---------------------------------------------------------------- source patterns
# (rule, languages, regex, what). `what` may use {1}, {2} for groups. Languages "*" = all source.

SRC = [
    # CODE-001: classical public-key crypto
    ("CODE-001", {"java"}, r'KeyPairGenerator\.getInstance\(\s*"(RSA|EC|DSA|DH|XDH|X25519|Ed25519|EdDSA|DiffieHellman)"', "{1} key generation"),
    ("CODE-001", {"java"}, r'KeyAgreement\.getInstance\(\s*"(ECDH|DH|XDH|X25519|DiffieHellman)"', "{1} key agreement"),
    ("CODE-001", {"java"}, r'Signature\.getInstance\(\s*"(SHA(?:256|384|512)with(?:RSA|ECDSA|DSA)\w*|Ed25519|EdDSA|RSASSA-PSS)"', "{1} signatures"),
    ("CODE-001", {"java"}, r'Cipher\.getInstance\(\s*"RSA/(?!ECB/PKCS1Padding)', "RSA encryption"),
    ("CODE-001", {"python"}, r'\b(rsa|ec|dsa)\.generate_private_key\(', "{1} key generation (cryptography)"),
    ("CODE-001", {"python"}, r'\b(Ed25519|X25519|Ed448|X448)PrivateKey\.generate\(', "{1} key generation"),
    ("CODE-001", {"python"}, r'\bdh\.generate_parameters\(', "DH parameters"),
    ("CODE-001", {"python"}, r'from\s+Crypto(?:dome)?\.PublicKey\s+import\s+(RSA|ECC|DSA)', "{1} (PyCryptodome)"),
    ("CODE-001", {"go"}, r'"crypto/(rsa|ecdsa|ecdh|dsa|ed25519|elliptic)"', "crypto/{1} imported"),
    ("CODE-001", {"js"}, r'generateKeyPair(?:Sync)?\(\s*[\'"](rsa|rsa-pss|ec|dsa|dh|ed25519|ed448|x25519|x448)[\'"]', "{1} key generation"),
    ("CODE-001", {"js"}, r'\bcreate(ECDH|DiffieHellman)\(', "{1}"),
    ("CODE-001", {"js"}, r'name:\s*[\'"](RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519)[\'"]', "WebCrypto {1}"),
    ("CODE-001", {"js"}, r'pki\.rsa\.generateKeyPair|new\s+NodeRSA\b', "RSA key generation"),
    ("CODE-001", {"cs"}, r'\b(RSA|ECDsa|ECDiffieHellman|DSA)\.Create\(', "{1}"),
    ("CODE-001", {"cs"}, r'new\s+(RSACryptoServiceProvider|DSACryptoServiceProvider|ECDsaCng|RSACng)\b', "{1}"),
    ("CODE-001", {"c"}, r'\b(RSA_generate_key(?:_ex)?|EC_KEY_new_by_curve_name|DH_generate_key|DSA_generate_key|EVP_RSA_gen|EVP_EC_gen)\b', "{1}"),
    ("CODE-001", {"c"}, r'EVP_PKEY_CTX_new_id\(\s*EVP_PKEY_(RSA|EC|DH|DSA|X25519|X448|ED25519|ED448)\b', "{1} key generation"),
    ("CODE-001", {"c"}, r'EVP_PKEY_CTX_new_from_name\([^,]*,\s*"(RSA|EC|DH|DSA|X25519|X448|ED25519|ED448)"', "{1} key generation"),
    ("CODE-001", {"rust"}, r'\b(RsaPrivateKey::new|p256::|p384::|p521::|ed25519_dalek|x25519_dalek|k256::)', "{1}"),
    ("CODE-001", {"rust"}, r'ring::(?:signature|agreement)::(RSA_\w+|ECDSA_\w+|ED25519|X25519|ECDH_\w+)', "ring {1}"),
    ("CODE-001", {"php"}, r'OPENSSL_KEYTYPE_(RSA|EC|DSA|DH)\b', "openssl_pkey_new {1}"),
    ("CODE-001", {"php"}, r'\bsodium_crypto_(sign|box|kx)_keypair\(', "libsodium {1} keypair (Ed25519/X25519)"),

    # CODE-002: TLS groups pinned without a PQ group (the value is checked by no_pq)
    ("CODE-002", {"go"}, r'CurvePreferences:\s*\[\]tls\.CurveID\{([^}]*)\}', "Go CurvePreferences {1}"),
    ("CODE-002", {"java", "*cfg"}, r'jdk\.tls\.namedGroups"?\s*[,=:]\s*"?([A-Za-z0-9_,\s]+)', "jdk.tls.namedGroups={1}"),
    ("CODE-002", {"js"}, r'ecdhCurve:\s*[\'"]((?!auto[\'"])[^\'"]+)[\'"]', "Node ecdhCurve {1}"),
    ("CODE-002", {"python"}, r'set_ecdh_curve\(\s*[\'"]([^\'"]+)[\'"]', "set_ecdh_curve({1})"),
    ("CODE-002", {"c"}, r'SSL(?:_CTX)?_set1_(?:groups|curves)_list\(\s*[^,]+,\s*"([^"]+)"', "TLS groups {1}"),
    ("CODE-002", {"rust"}, r'kx_groups:\s*vec!\[([^\]]*)\]', "rustls kx_groups {1}"),

    # CODE-003: broken or weak crypto (no value check)
    ("CODE-003", {"java"}, r'Cipher\.getInstance\(\s*"((?:DES|DESede|TripleDES|RC4|ARCFOUR|RC2|Blowfish)[^"]*|AES(?:/ECB[^"]*)?|[^"]*/ECB/[^"]*|RSA/ECB/PKCS1Padding|RSA)"', "cipher {1}"),
    ("CODE-003", {"java"}, r'Signature\.getInstance\(\s*"((?:MD5|SHA1)with\w+)"', "{1} signatures"),
    ("CODE-003", {"java"}, r'KeyPairGenerator[\s\S]{0,200}?\.initialize\(\s*(512|768|1024)\b', "RSA/DSA key of {1} bits"),
    ("CODE-003", {"java"}, r'SSLContext\.getInstance\(\s*"(SSLv3|TLSv1|TLSv1\.1)"', "{1} only"),
    ("CODE-003", {"java"}, r'new\s+IvParameterSpec\(\s*new\s+byte\[', "fixed (all-zero) IV"),
    ("CODE-003", {"python"}, r'\b(DES3?|ARC4|Blowfish|ARC2)\.new\(|algorithms\.(TripleDES|ARC4|Blowfish|CAST5|IDEA|SEED)\(', "{1}{2} cipher"),
    ("CODE-003", {"python"}, r'\bMODE_ECB\b|modes\.ECB\(', "ECB mode"),
    ("CODE-003", {"python"}, r'PKCS1_v1_5\.new\(|padding\.PKCS1v15\(\)', "RSA PKCS#1 v1.5 (check: encryption is broken, signatures are only classical)"),
    ("CODE-003", {"python"}, r'key_size\s*=\s*(512|768|1024)\b|RSA\.generate\(\s*(512|768|1024)\b', "RSA key of {1}{2} bits"),
    ("CODE-003", {"python"}, r'ssl\.PROTOCOL_(SSLv23|SSLv3|TLSv1|TLSv1_1)\b|TLSVersion\.(TLSv1|TLSv1_1)\b', "{1}{2}"),
    ("CODE-003", {"go"}, r'"crypto/(des|rc4)"', "crypto/{1} imported"),
    ("CODE-003", {"go"}, r'MinVersion:\s*tls\.(VersionTLS10|VersionTLS11|VersionSSL30)', "MinVersion {1}"),
    ("CODE-003", {"go"}, r'rsa\.GenerateKey\([^,]+,\s*(512|768|1024)\)', "RSA key of {1} bits"),
    ("CODE-003", {"js"}, r'createCipheriv?\(\s*[\'"]((?:des|des3|des-ede3|rc4|rc2|bf|blowfish)[^\'"]*|[^\'"]*-ecb)[\'"]', "cipher {1}"),
    ("CODE-003", {"js"}, r'modulusLength:\s*(512|768|1024)\b', "RSA key of {1} bits"),
    ("CODE-003", {"js"}, r'(?:minVersion|secureProtocol):\s*[\'"](TLSv1|TLSv1\.1|TLSv1_method|TLSv1_1_method|SSLv3_method)[\'"]', "{1}"),
    ("CODE-003", {"js"}, r'RSA_PKCS1_PADDING\b', "RSA PKCS#1 v1.5 encryption"),
    ("CODE-003", {"cs"}, r'\b(DES|TripleDES|RC2)\.Create\(|new\s+(DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider)\b', "{1}{2}"),
    ("CODE-003", {"cs"}, r'CipherMode\.ECB\b', "ECB mode"),
    ("CODE-003", {"cs"}, r'RSAEncryptionPadding\.Pkcs1\b', "RSA PKCS#1 v1.5 encryption"),
    ("CODE-003", {"cs"}, r'SslProtocols\.(Ssl3|Tls|Tls11)\b', "SslProtocols.{1}"),
    ("CODE-003", {"c"}, r'\bEVP_(des_\w+|rc4\w*|bf_\w+|aes_\d+_ecb)\(', "EVP_{1}"),
    ("CODE-003", {"c"}, r'\b(SSLv3_method|TLSv1_method|TLSv1_1_method)\b', "{1}"),
    ("CODE-003", {"c"}, r'RSA_PKCS1_PADDING\b', "RSA PKCS#1 v1.5 padding"),
    ("CODE-003", {"php"}, r'openssl_(?:en|de)crypt\([^,]+,\s*[\'"]((?:des|rc4|bf)[^\'"]*|[^\'"]*-ecb)[\'"]', "cipher {1}"),
    ("CODE-003", {"php"}, r'\b(md5|sha1)\(\s*\$\w*pass', "{1} password hash"),
    ("CODE-003", {"*"}, r'\b(?:md5|sha1|MD5|SHA1)\s*\(\s*[\w.$]*(?:password|passwd|pwd)\b', "MD5/SHA-1 password hash"),

    # CODE-006: plain MD5/SHA-1 hashing (purpose unknown)
    ("CODE-006", {"java"}, r'MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"', "{1} digest"),
    ("CODE-006", {"python"}, r'hashlib\.(md5|sha1)\(', "{1}"),
    ("CODE-006", {"go"}, r'\b(md5|sha1)\.(?:New|Sum)\b|"crypto/(md5|sha1)"', "{1}{2}"),
    ("CODE-006", {"js"}, r'createHash\(\s*[\'"](md5|sha1)[\'"]', "{1}"),
    ("CODE-006", {"cs"}, r'\b(MD5|SHA1)\.(?:Create|HashData)\(', "{1}"),

    # CODE-005: post-quantum crypto already in use
    ("CODE-005", {"java"}, r'getInstance\(\s*"(ML-KEM(?:-\d+)?|ML-DSA(?:-\d+)?|SLH-DSA[\w-]*)"', "{1}"),
    ("CODE-005", {"go"}, r'"crypto/(mlkem)"|"(filippo\.io/mlkem768)"|"github\.com/cloudflare/circl/(kem/mlkem|sign/mldsa)[^"]*"|tls\.(X25519MLKEM768)', "{1}{2}{3}{4}"),
    # Python and JS: library calls, a WebCrypto algorithm name, or the TLS group as a string. A bare algorithm name
    # ("ML-DSA-65" as a chart key or in a figure label) doesn't count, and the TLS group
    # counts only on a line that sets groups or curves.
    ("CODE-005", {"python"}, r'\b(oqs\.(?:KeyEncapsulation|Signature)|(?:from|import)\s+pqcrypto\w*|mlkem\.\w+|mldsa\.\w+)'
                             r'''|(?:[Gg]roups?|[Cc]urves?|[Ee][Cc][Dd][Hh]\w*)\b[^\n]{0,80}?['"`][^'"`\n]*?(X25519MLKEM768)''', "{1}{2}"),
    ("CODE-005", {"js"}, r'(@noble/post-quantum|\bml_kem\d+\.\w+|\bml_dsa\d+\.\w+)'
                         r'''|name\s*:\s*['"`](ML-KEM-\d+|ML-DSA-\d+|SLH-DSA-[\w-]+)['"`]'''
                         r'''|(?:[Gg]roups?|[Cc]urves?|[Ee][Cc][Dd][Hh]\w*)\b[^\n]{0,80}?['"`][^'"`\n]*?(X25519MLKEM768)''', "{1}{2}{3}"),
    ("CODE-005", {"cs"}, r'\b(MLKem|MLDsa|SlhDsa)\b', "{1}"),
    ("CODE-005", {"c"}, r'\b(OQS_KEM_new|OQS_SIG_new|X25519MLKEM768|EVP_PKEY_CTX_new_from_name\([^,]*,\s*"ML-(?:KEM|DSA)[^"]*")', "{1}"),
    ("CODE-005", {"rust"}, r'\b(ml_kem|ml_dsa|pqcrypto\w*|oqs::|X25519MLKEM768)', "{1}"),
]

# ---------------------------------------------------------------- config patterns (any config-like file)

CFG = [
    ("CFG-001", r'^\s*ssl_ecdh_curve\s+([^;#]+);', "nginx ssl_ecdh_curve {1}", "nopq"),
    ("CFG-001", r'SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+(\S+)', "Apache Groups {1}", "nopq"),
    ("CFG-001", r'^\s*(?:ssl-default-bind-curves|ssl-default-server-curves)\s+(\S+)', "HAProxy curves {1}", "nopq"),
    ("CFG-001", r'^\s*bind\b.*\bcurves\s+(\S+)', "HAProxy bind curves {1}", "nopq"),
    ("CFG-001", r'ecdh_curves:\s*(\[[^\]]*\]|"[^"]+")', "Envoy ecdh_curves {1}", "nopq"),
    ("CFG-001", r'curvePreferences:\s*(\[[^\]]*\]|(?:\s*-\s*\S+)+)', "Traefik curvePreferences {1}", "nopq"),
    ("CFG-001", r'^\s*curves\s+([A-Za-z0-9_ ]+)$', "Caddy curves {1}", "caddy"),
    ("CFG-001", r'ssl-ecdh-curve["\']?\s*:\s*["\']?([^"\'\n]+)', "ingress-nginx ssl-ecdh-curve {1}", "nopq"),
    ("CFG-002", r'^\s*ssl_protocols\s+([^;#]+);', "nginx ssl_protocols {1}", "oldproto"),
    ("CFG-002", r'^\s*SSLProtocol\s+(.+)$', "Apache SSLProtocol {1}", "apache"),
    ("CFG-002", r'ssl-protocols["\']?\s*:\s*["\']?([^"\'\n]+)', "ingress-nginx ssl-protocols {1}", "oldproto"),
    ("CFG-002", r'^\s*(?:ssl_ciphers|SSLCipherSuite|ssl-default-bind-ciphers|ssl-default-server-ciphers|CipherString|cipher_suites?)\s*[=:]?\s*["\']?([^;#\n]+)', "cipher list {1}", "ciphers"),
    ("CFG-002", r'\bssl-min-ver\s+(TLSv1\.0|TLSv1\.1|SSLv3)\b|\bforce-(tlsv10|tlsv11|sslv3)\b', "HAProxy {1}{2}", None),
    ("CFG-002", r'tls_minimum_protocol_version:\s*(TLSv1_0|TLSv1_1)\b', "Envoy minimum {1}", None),
    ("CFG-002", r'minVersion:\s*["\']?(VersionTLS10|VersionTLS11)\b', "Traefik minVersion {1}", None),
    ("CFG-002", r'^\s*protocols\s+(tls1\.[01])\b', "Caddy protocols {1}", "caddy-old"),
    ("CFG-002", r'^\s*MinProtocol\s*=\s*(SSLv3|TLSv1(?:\.1)?)\s*$', "OpenSSL MinProtocol {1}", None),
    ("CFG-002", r'^\s*tls-version-min\s+(1\.0|1\.1)\b', "OpenVPN tls-version-min {1}", None),
    ("CFG-002", r'^\s*(?:cipher|data-ciphers)\s+.*\b(BF-CBC|DES-\S+|RC2-\S+|CAST5-\S+)', "OpenVPN cipher {1}", None),
    ("CFG-002", r'^\s*jdk\.tls\.disabledAlgorithms\s*=\s*(.*)$', "java.security jdk.tls.disabledAlgorithms leaves TLS 1.0/1.1 enabled", "javadisabled"),
    ("CFG-002", r'^\s*(LEGACY)\b', "crypto-policies {1}", "cryptopolicy"),
    ("CFG-002", r'ssl_policy\s*=\s*"(ELBSecurityPolicy-(?:2015-05|2016-08|TLS-1-0-\S*|TLS-1-1-\S*|FS-2018-06|FS-1-1-\S*))"', "AWS ELB policy {1} allows TLS 1.0/1.1", None),
    ("CFG-002", r'SslPolicy:\s*["\']?(ELBSecurityPolicy-(?:2015-05|2016-08|TLS-1-0-\S*|TLS-1-1-\S*|FS-2018-06|FS-1-1-\S*))', "AWS ELB policy {1} allows TLS 1.0/1.1", None),
    ("CFG-002", r'minimum_protocol_version\s*=\s*"(SSLv3|TLSv1|TLSv1_2016|TLSv1\.1_2016)"', "CloudFront minimum {1}", None),
    ("CFG-002", r'security_policy\s*=\s*"(TLS_1_0)"', "API Gateway {1}", None),
    ("CFG-002", r'(?:min_tls_version|minimum_tls_version|minimumTlsVersion|MinimumTlsVersion)["\']?\s*[=:]\s*["\']?(1\.0|1\.1|TLS1_0|TLS1_1|TLS_1_0|TLS_1_1|Tls10|Tls11)\b', "minimum TLS {1}", None),
    ("CFG-002", r'policy_name\s*=\s*"(AppGwSslPolicy2015\d+)"', "Azure Application Gateway {1} allows TLS 1.0", None),
    ("CFG-002", r'profile\s*=\s*"(COMPATIBLE)"', "GCP SSL policy {1}", None),
    ("CFG-003", r'^\s*(?:Groups|Curves)\s*=\s*(.+)$', "OpenSSL Groups {1}", "nopq"),
    ("CFG-004", r'ssl_policy\s*=\s*"(ELBSecurityPolicy-[^"]+)"', "AWS ELB policy {1}", "nopqpolicy"),
    ("CFG-004", r'SslPolicy:\s*["\']?(ELBSecurityPolicy-[\w-]+)', "AWS ELB policy {1}", "nopqpolicy"),
    ("CFG-004", r'security_policy\s*=\s*"(TLS_1_2)"', "API Gateway {1}: check for a policy with ML-KEM", None),
    ("CFG-005", r'^\s*(?:proposals|esp_proposals|ike|esp)\s*=\s*(.+)$', "IPsec proposals {1}", "ipsec"),
    ("CFG-005", r'^\s*tls-groups\s+(.+)$', "OpenVPN tls-groups {1}", "nopq"),
]

DOCKER_OPENSSL = [  # base image -> (OpenSSL version it ships), from the distributions' package versions
    (r"^(?:docker\.io/)?(?:library/)?ubuntu:(?:20\.04|focal)", "1.1.1"), (r"^(?:library/)?ubuntu:(?:22\.04|jammy)", "3.0"),
    (r"^(?:library/)?ubuntu:(?:24\.04|noble)", "3.0"), (r"^(?:library/)?debian:(?:10|buster)", "1.1.1"),
    (r"^(?:library/)?debian:(?:11|bullseye)", "1.1.1"), (r"^(?:library/)?debian:(?:12|bookworm)", "3.0"),
    (r"^(?:library/)?debian:(?:13|trixie)", "3.5"), (r"^(?:library/)?alpine:3\.(?:1[0-6])\b", "1.1.1"),
    (r"^(?:library/)?alpine:3\.(?:1[7-9]|20)\b", "3.x (before 3.5)"), (r"^(?:library/)?alpine:3\.21\b", "3.3"),
    (r"^(?:library/)?alpine:3\.(?:2[2-9])\b", "3.5"),
    (r"[:-](?:bullseye|buster)\b", "1.1.1"), (r"[:-]bookworm\b", "3.0"), (r"[:-]trixie\b", "3.5"),
    (r"[:-](?:jammy|noble)\b", "3.0"), (r"[:-]focal\b", "1.1.1"),
]
PQ_LIBS = re.compile(r'(@noble/post-quantum|liboqs[\w-]*|\boqs\b|pqcrypto[\w-]*|\bml-kem\b|\bml-dsa\b|kyber-py|dilithium-py|'
                     r'filippo\.io/mlkem768|cloudflare/circl|org\.openquantumsafe|\bliboqs-python\b)', re.I)


def version_tuple(v: str):
    nums = re.findall(r"\d+", v)
    return tuple(int(x) for x in nums[:3]) if nums else None


def openssl_status(v: str) -> tuple[str, str]:
    t = version_tuple(v)
    if t and t >= (3, 5):
        return "pq-default", "OpenSSL 3.5+: X25519MLKEM768 on by default"
    return "no-pq", "OpenSSL before 3.5: no ML-KEM"


def go_status(v: str) -> tuple[str, str]:
    t = version_tuple(v)
    if not t:
        return "unknown", ""
    if t >= (1, 24):
        return "pq-default", "Go 1.24+: X25519MLKEM768 on by default in crypto/tls"
    if t >= (1, 23):
        return "pq-api", "Go 1.23 offers the draft X25519Kyber768; 1.24 switches to standard ML-KEM"
    return "no-pq", "Go before 1.23: no post-quantum key exchange"


def jdk_status(v: str) -> tuple[str, str]:
    t = version_tuple(v)
    if not t:
        return "unknown", ""
    major = t[1] if t[0] == 1 and len(t) > 1 else t[0]
    if major >= 24:
        return "pq-api", "JDK 24+: ML-KEM and ML-DSA APIs (JEP 496/497); check your JDK's notes for hybrid TLS"
    return "no-pq", "JDK before 24: no ML-KEM or ML-DSA in the JDK"


def dotnet_status(v: str) -> tuple[str, str]:
    t = version_tuple(v)
    if not t:
        return "unknown", ""
    if t[0] >= 10:
        return "pq-api", ".NET 10+: MLKem and MLDsa classes (where the OS crypto library supports them)"
    return "no-pq", ".NET before 10: no ML-KEM or ML-DSA classes"


def bc_status(v: str) -> tuple[str, str]:
    t = version_tuple(v)
    if not t:
        return "unknown", ""
    if t >= (1, 79):
        return "pq-api", "Bouncy Castle 1.79+: final ML-KEM, ML-DSA and SLH-DSA"
    return "no-pq", "Bouncy Castle before 1.79: only draft Kyber/Dilithium, or none"


def dockerfile_deps(path: str, text: str) -> list[Dep]:
    out = []
    for n, ln in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", ln, re.I)
        if not m or m.group(1).lower() == "scratch" or "$" in m.group(1):
            continue
        img = m.group(1).lower().split("@")[0]               # drop a @sha256: digest
        name = img.split("/")[-1]
        for pat, ver in DOCKER_OPENSSL:
            if re.search(pat, img):
                st, note = openssl_status(ver)
                out.append(Dep(path, n, f"OpenSSL in {img}", ver, st, note))
                break
        lang = re.match(r"(golang|eclipse-temurin|openjdk|amazoncorretto|ibmjava|sapmachine|mcr\.microsoft\.com/dotnet/\w+|dotnet/\w+|aspnet|sdk|runtime):(\S+)", name if "microsoft" not in img else img.split("mcr.microsoft.com/")[-1])
        if lang:
            kind, tag = lang.group(1), lang.group(2)
            if kind == "golang":
                st, note = go_status(tag)
                out.append(Dep(path, n, f"Go ({img})", tag.split("-")[0], st, note))
            elif kind in ("eclipse-temurin", "openjdk", "amazoncorretto", "ibmjava", "sapmachine"):
                st, note = jdk_status(tag)
                out.append(Dep(path, n, f"JDK ({img})", tag.split("-")[0], st, note))
            else:
                st, note = dotnet_status(tag)
                out.append(Dep(path, n, f".NET ({img})", tag.split("-")[0], st, note))
    return out


def manifest_deps(path: str, name: str, text: str) -> list[Dep]:
    out = []
    lines = text.splitlines()

    def at(pos):
        return text.count("\n", 0, pos) + 1

    if name == "go.mod":
        for m in re.finditer(r"(?m)^\s*(go|toolchain)\s+(?:go)?(\d+\.\d+(?:\.\d+)?)", text):
            st, note = go_status(m.group(2))
            out.append(Dep(path, at(m.start()), f"Go ({m.group(1)} directive)", m.group(2), st, note))
    if name in ("pom.xml", "build.gradle", "build.gradle.kts") or name.endswith((".gradle", ".gradle.kts")):
        for m in re.finditer(r"<(?:maven\.compiler\.(?:release|source|target)|java\.version|release)>\s*(\d+(?:\.\d+)?)\s*<|"
                             r"JavaLanguageVersion\.of\(\s*(\d+)\s*\)|sourceCompatibility\s*=\s*['\"]?(?:JavaVersion\.VERSION_)?(\d+(?:[._]\d+)?)", text):
            v = next(g for g in m.groups() if g).replace("_", ".")
            st, note = jdk_status(v)
            out.append(Dep(path, at(m.start()), "JDK (build target)", v, st, note))
        for m in re.finditer(r"(bcprov|bcpkix|bctls)-jdk\d+on[\s\S]{0,120}?<version>\s*([\d.]+)\s*<|"
                             r"['\"]org\.bouncycastle:(bcprov|bcpkix|bctls)-jdk\d+on:([\d.]+)['\"]", text):
            art, v = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            st, note = bc_status(v)
            out.append(Dep(path, at(m.start()), f"Bouncy Castle {art}", v, st, note))
    if name.endswith(".csproj") or name == "global.json":
        for m in re.finditer(r"<TargetFrameworks?>\s*([^<]+)<|\"version\"\s*:\s*\"(\d+\.\d+\.\d+)\"", text):
            for tf in re.findall(r"net(\d+\.\d+)|^(\d+\.\d+\.\d+)$", (m.group(1) or m.group(2)).strip()):
                v = tf[0] or tf[1]
                st, note = dotnet_status(v)
                out.append(Dep(path, at(m.start()), ".NET", v, st, note))
    if name in (".java-version", ".sdkmanrc", ".tool-versions"):
        for n, ln in enumerate(lines, 1):
            m = re.search(r"(?:^|java[=\s]+)(?:\w+-)?(\d+(?:\.\d+)*)", ln.strip())
            if m and (name != ".tool-versions" or ln.strip().startswith("java")):
                st, note = jdk_status(m.group(1))
                out.append(Dep(path, n, "JDK", m.group(1), st, note))
            m = re.match(r"\s*golang\s+(\d+\.\d+(?:\.\d+)?)", ln)
            if m and name == ".tool-versions":
                st, note = go_status(m.group(1))
                out.append(Dep(path, n, "Go", m.group(1), st, note))
    if name in ("conanfile.txt", "vcpkg.json", "conanfile.py"):
        for m in re.finditer(r"openssl[/\"\s:]+(?:\"version>=\"\s*:\s*\")?(\d+\.\d+\.\d+)", text, re.I):
            st, note = openssl_status(m.group(1))
            out.append(Dep(path, at(m.start()), "OpenSSL", m.group(1), st, note))
    if re.search(r"(bom|sbom|\.cdx|\.spdx)[^/]*\.json$", name):
        for m in re.finditer(r'"name"\s*:\s*"(openssl|libssl\d*|libcrypto\d*|openssl-libs)"\s*,[\s\S]{0,200}?"(?:version|versionInfo)"\s*:\s*"([^"]+)"', text, re.I):
            st, note = openssl_status(m.group(2))
            out.append(Dep(path, at(m.start()), f"OpenSSL ({m.group(1)})", m.group(2), st, note))
    if name in ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt", "pyproject.toml",
                "poetry.lock", "pipfile.lock", "cargo.toml", "cargo.lock", "go.mod", "go.sum", "pom.xml", "build.gradle",
                "build.gradle.kts"):
        seen = set()
        for m in PQ_LIBS.finditer(text):
            lib = m.group(1)
            if lib.lower() in seen:
                continue
            seen.add(lib.lower())
            out.append(Dep(path, at(m.start()), lib, "", "pq-lib", "post-quantum library"))
    return out


# ---------------------------------------------------------------- the scan

def _snippet(line: str) -> str:
    s = line.strip()
    return s if len(s) <= 140 else s[:137] + "…"


def _fmt(what: str, m: re.Match) -> str:
    out = what
    for k in range(1, 5):
        token = "{" + str(k) + "}"
        if token in out:
            try:
                g = m.group(k)
            except IndexError:
                g = None
            out = out.replace(token, (g or "").strip())
    return re.sub(r"\s+", " ", out)


def _cfg_ok(check: str | None, value: str) -> str | None:
    """None when the matched setting is fine; otherwise an extra word for `what` ('' = just flag)."""
    v = value.strip()
    if check is None:
        return ""
    if check == "nopq":
        return "" if no_pq(v) else None
    if check == "oldproto":
        old = [p for p in re.split(r"[\s,]+", v) if p in ("SSLv3", "TLSv1", "TLSv1.1")]
        return f" (enables {', '.join(old)})" if old else None
    if check == "apache":
        old = apache_protocols(v)
        return f" (enables {', '.join(sorted(old))})" if old else None
    if check == "ciphers":
        bad = weak_cipher_tokens(v)
        return f" (weak: {', '.join(bad[:5])})" if bad else None
    if check == "javadisabled":
        return "" if not re.search(r"\bTLSv1\.1\b", v) or not re.search(r"\bTLSv1\b(?!\.)", v) else None
    if check == "caddy":
        return "" if no_pq(v) else None
    if check == "caddy-old":
        return ""
    if check == "cryptopolicy":
        return ""
    if check == "nopqpolicy":
        return "" if "PQ" not in v.upper() else None
    if check == "ipsec":
        return "" if no_pq(v) and re.search(r"(aes|chacha|modp|ecp|curve|x25519|sha)", v, re.I) else None
    return ""


def ignore_patterns(root: str) -> list[str]:
    p = os.path.join(root, ".pqscanignore")
    try:
        with open(p, encoding="utf-8") as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    except OSError:
        return []


def scan_text(res: CodeScan, path: str, rel: str, text: str) -> None:
    base = os.path.basename(path)
    name = base.lower()
    ext = os.path.splitext(name)[1]
    lang = LANG.get(ext)
    is_test = bool(TEST_RE.search(rel))
    lines = text.splitlines()
    counts: dict[tuple, int] = {}

    def add(rule: str, pos: int, what: str) -> None:
        n = text.count("\n", 0, pos) + 1
        line = lines[n - 1] if n - 1 < len(lines) else ""
        if "pq-scan: ignore" in line:
            return
        key = (rule, rel)
        counts[key] = counts.get(key, 0) + 1
        if counts[key] > MAX_HITS_PER_RULE_FILE:
            return
        res.hits.append(Hit(rule, rel, n, what, _snippet(line), is_test))

    if lang:
        res.languages[lang] = res.languages.get(lang, 0) + 1
        for rule, langs, pat, what in SRC:
            if lang not in langs and "*" not in langs:
                continue
            for m in re.finditer(pat, text):
                if rule == "CODE-002" and not no_pq(m.group(1) or ""):
                    continue
                g = next((k for k in range(1, (m.lastindex or 0) + 1) if m.group(k)), None)
                add(rule, m.start(g) if g else m.start(), _fmt(what, m))   # the line of the value, not the call
    is_config = not lang and (ext in CONFIG_EXTS or name in CONFIG_NAMES or re.match(r"requirements[\w.-]*\.txt$", name) or name.startswith(("dockerfile", "caddyfile"))
                              or name.endswith((".conf", ".cnf")))
    if is_config:
        for rule, pat, what, check in CFG:
            if check and check.startswith("caddy") and not name.startswith("caddyfile"):
                continue
            if rule == "CFG-002" and check == "cryptopolicy" and not rel.endswith("crypto-policies/config"):
                continue
            if rule == "CFG-005" and check == "ipsec" and not re.search(r"swanctl|ipsec|libreswan|strongswan|charon|\bconn\b|connections\s*\{", text):
                continue
            for m in re.finditer(pat, text, re.M):
                value = next((g for g in m.groups() if g), "")
                extra = _cfg_ok(check, value)
                if extra is None:
                    continue
                add(rule, m.start(), _fmt(what, m) + extra)
        for rule, langs, pat, what in SRC:                   # jdk.tls.namedGroups in properties files
            if "*cfg" in langs:
                for m in re.finditer(pat, text):
                    if no_pq(m.group(1) or ""):
                        add(rule, m.start(), _fmt(what, m))
        wireguard(res, rel, text, is_test)
        jwk_private(res, rel, text, is_test)
    found = []
    if name.startswith("dockerfile") or name.endswith(".dockerfile") or name == "containerfile":
        found += dockerfile_deps(rel, text)
    found += manifest_deps(rel, name, text)
    seen = {(d.path, d.name, d.version) for d in res.deps}
    for d in found:
        if (d.path, d.name, d.version) not in seen:
            seen.add((d.path, d.name, d.version))
            res.deps.append(d)


def wireguard(res: CodeScan, rel: str, text: str, is_test: bool) -> None:
    if "[Peer]" not in text or "PublicKey" not in text:
        return
    for m in re.finditer(r"(?ms)^\[Peer\]\s*$(.*?)(?=^\[|\Z)", text):
        if not re.search(r"(?m)^\s*PresharedKey\s*=", m.group(1)):
            n = text.count("\n", 0, m.start()) + 1
            res.hits.append(Hit("CFG-005", rel, n, "WireGuard peer without PresharedKey", "[Peer]", is_test))


def jwk_private(res: CodeScan, rel: str, text: str, is_test: bool) -> None:
    for m in re.finditer(r'"kty"\s*:\s*"(RSA|EC|OKP|AKP)"', text):
        window = text[max(0, m.start() - 2000):m.start() + 4000]
        if re.search(r'"d"\s*:\s*"[A-Za-z0-9_-]{20,}"', window):
            n = text.count("\n", 0, m.start()) + 1
            res.hits.append(Hit("CODE-004", rel, n, f"private JWK ({m.group(1)})", '"kty": "' + m.group(1) + '", "d": …', is_test))
            return


PEM_KEY = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n(?:[A-Za-z-]+: [^\n]*\r?\n)*\r?\n?"
                     rb"(?:[A-Za-z0-9+/=]{40,}\r?\n)+[A-Za-z0-9+/=]*\r?\n?-----END [A-Z ]*PRIVATE KEY-----")


def _real_key(git: str, top: str, rev: str, path: str) -> bool:
    """True if the file at that revision holds a PEM private key with a body, not just the marker text."""
    p = subprocess.run([git, "-C", top, "show", f"{rev}:{path}"], capture_output=True, timeout=60)
    return p.returncode == 0 and bool(PEM_KEY.search(p.stdout))


def git_history(res: CodeScan, root: str) -> None:
    git = shutil.which("git")
    if not git:
        res.git_history = "git not found"
        return
    p = subprocess.run([git, "-C", root, "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    if p.returncode != 0:
        res.git_history = "not a git repository"
        return
    top = p.stdout.strip()
    n = subprocess.run([git, "-C", root, "rev-list", "--all", "--count"], capture_output=True, text=True).stdout.strip()
    p = subprocess.run([git, "-C", root, "log", "--all", "--format=@@%h %ad", "--date=short", "--name-only",
                        "-G", "-----BEGIN [A-Z ]*PRIVATE KEY-----"], capture_output=True, text=True, timeout=600)
    res.git_history = f"checked {n or '?'} commits"
    current = ""
    present = {h.path for h in res.hits if h.rule == "CODE-004"}
    reported = set()
    for ln in p.stdout.splitlines():
        if ln.startswith("@@"):
            current = ln[2:]
        elif ln.strip():
            rel = os.path.relpath(os.path.join(top, ln.strip()), os.path.realpath(root))   # git gives the resolved path
            if rel in reported or not current:
                continue
            # -G matches the marker text anywhere, including code that searches for it. Count the commit only if
            # the file, as of that commit or just before it (a commit that removed the key), holds a real PEM key.
            rev = current.split()[0]
            if not any(_real_key(git, top, r, ln.strip()) for r in (rev, rev + "^")):
                continue
            reported.add(rel)
            if rel in present:                             # already reported from the tree: say since when
                for h in res.hits:
                    if h.rule == "CODE-004" and h.path == rel and "committed" not in h.what:
                        h.what += f", committed in {current.split()[0]}"
                continue
            where = ("the file is still in the tree" if os.path.exists(os.path.join(root, rel))
                     else "the file is gone from the tree, the key is still in history")
            res.hits.append(Hit("CODE-004", rel, 0, f"private key in git history (commit {current}; {where})",
                                "", bool(TEST_RE.search(rel))))


def scan(t, timeout: float = 15.0, history: bool = True) -> CodeScan:
    root = os.path.abspath(os.path.expanduser(t.host or "."))
    res = CodeScan(target=t.label, root=root, scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    if not os.path.isdir(root):
        res.error, res.error_detail = "unexpected", f"{root}: not a folder"
        return res
    ignores = ignore_patterns(root)
    ossl = None
    for d, dirs, files in os.walk(root):
        keep = []
        for x in sorted(dirs):
            relx = os.path.relpath(os.path.join(d, x), root)
            if x in SKIP_DIRS or x.startswith(".") and x not in (".github", ".gitlab", ".circleci", ".config") \
               or any(fnmatch.fnmatch(relx, p) or fnmatch.fnmatch(relx + "/", p) for p in ignores):
                if x not in (".git",) and x not in res.skipped_dirs and len(res.skipped_dirs) < 50:
                    res.skipped_dirs.append(relx)
                continue
            if os.path.islink(os.path.join(d, x)):
                continue
            keep.append(x)
        dirs[:] = keep
        for f in sorted(files):
            path = os.path.join(d, f)
            rel = os.path.relpath(path, root)
            if any(fnmatch.fnmatch(rel, p) for p in ignores):
                continue
            res.files_seen += 1
            if res.files_seen > MAX_FILES:
                res.notes.append(f"stopped after {MAX_FILES} files")
                break
            try:
                if os.path.islink(path) or os.path.getsize(path) > MAX_FILE:
                    continue
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            ext = os.path.splitext(f)[1].lower()
            # committed keys and keystores: reuse the phase 4 parser
            if b"PRIVATE KEY-----" in data or ext in (".p12", ".pfx", ".jks", ".jceks", ".keystore") \
               or data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
                inv = inventory.InventoryScan(rel, "files")
                if ossl is None:
                    ossl = inventory.openssl_mod.which_any() or ""
                inventory.analyze_file(path, data, inv, ossl or None, display=rel, check_perms=False)
                keys = [i for i in inv.items if i.what == "private key"]
                stores = [k for k in inv.keystores if k.private_keys or k.error]
                for i in keys:
                    line = data[:data.find(b"PRIVATE KEY-----")].count(b"\n") + 1 if b"PRIVATE KEY-----" in data else 0
                    res.hits.append(Hit("CODE-004", rel, line, f"private key ({i.label}{', encrypted' if i.encrypted else ''})",
                                        "", bool(TEST_RE.search(rel))))
                for k in stores:
                    if not keys:
                        res.hits.append(Hit("CODE-004", rel, 0, f"{k.format.upper()} keystore"
                                            + (f" with {k.private_keys} private key(s)" if k.private_keys else ""),
                                            "", bool(TEST_RE.search(rel))))
            if b"\x00" in data[:8000]:
                continue
            res.files_read += 1
            scan_text(res, path, rel, data.decode("utf-8", "replace"))
    if history:
        try:
            git_history(res, root)
        except (OSError, subprocess.TimeoutExpired) as e:
            res.git_history = f"git history not checked ({e})"
    return res
