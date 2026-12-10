"""Which groups and algorithms are post-quantum, hybrid or classical.

Names follow OpenSSL 3.5 output (`Negotiated TLS1.3 group`, `Peer Temp Key`, `Public Key
Algorithm`, `Signature Algorithm`) and OpenSSH algorithm names.
"""
from __future__ import annotations

PQ = "post-quantum"
HYBRID = "hybrid"
CLASSICAL = "classical"
UNKNOWN = "unknown"

# ---------------------------------------------------------------- TLS key exchange groups
HYBRID_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X448MLKEM1024"}
DRAFT_GROUPS = {"X25519Kyber768Draft00", "X25519Kyber768"}   # pre-standard Kyber
PQ_GROUPS = {"MLKEM512", "MLKEM768", "MLKEM1024"}
CLASSICAL_GROUPS = {
    "X25519", "X448", "secp256r1", "prime256v1", "P-256", "secp384r1", "P-384",
    "secp521r1", "P-521", "brainpoolP256r1tls13", "brainpoolP384r1tls13", "brainpoolP512r1tls13",
    "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192", "DH", "ECDH",
}
# Groups that meet CNSA 2.0 (ML-KEM-1024).
CNSA2_GROUPS = {"MLKEM1024", "SecP384r1MLKEM1024", "X448MLKEM1024"}

# Probed one at a time. X25519MLKEM768 first: it is what browsers send.
# (OpenSSL 3.5 has X448MLKEM1024 as a KEM but not as a TLS group, so it can't be probed.)
PROBE_GROUPS = [
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "MLKEM768", "MLKEM1024", "MLKEM512",
]

# ---------------------------------------------------------------- certificate algorithms
# Matched as lowercase prefixes of OpenSSL's names.
PQ_SIG_PREFIXES = ("ml-dsa", "mldsa", "id-ml-dsa", "slh-dsa", "slhdsa", "id-slh-dsa")
COMPOSITE_SIG_PREFIXES = ("mldsa44-", "mldsa65-", "mldsa87-", "id-mldsa", "composite")
CLASSICAL_SIG_PREFIXES = (
    "rsa", "sha1withrsa", "sha224withrsa", "sha256withrsa", "sha384withrsa", "sha512withrsa",
    "md5withrsa", "rsassa-pss", "id-ecpublickey", "ec", "ecdsa", "ed25519", "ed448", "dsa",
)
CNSA2_SIGS = {"ml-dsa-87", "id-ml-dsa-87"}

# ---------------------------------------------------------------- SSH (phase 3)
SSH_HYBRID_KEX = {"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
                  "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}
# Not algorithms: extension and strict-kex markers inside the kex list.
SSH_PSEUDO_KEX = ("ext-info-", "kex-strict-", "kex-guess")
SSH_WEAK_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}
SSH_WEAK_HOSTKEYS = {"ssh-dss", "ssh-rsa"}            # ssh-rsa = RSA with SHA-1 signatures
# Kept to what is actually weak, so stock OpenSSH (which still offers hmac-sha1-etm and
# umac-64-etm) doesn't get a finding.
SSH_WEAK_CIPHERS_PREFIX = ("3des", "arcfour", "blowfish", "cast128", "aes128-cbc", "aes192-cbc", "aes256-cbc",
                           "rijndael-cbc", "none")
SSH_WEAK_MACS = {"hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-md5-etm@openssh.com",
                 "hmac-md5-96-etm@openssh.com", "hmac-sha1-96-etm@openssh.com", "none"}


def classify_group(name: str | None) -> str:
    if not name:
        return UNKNOWN
    n = name.strip()
    if n in HYBRID_GROUPS or n in DRAFT_GROUPS:
        return HYBRID
    if n in PQ_GROUPS:
        return PQ
    if n in CLASSICAL_GROUPS:
        return CLASSICAL
    return UNKNOWN


def classify_sig(name: str | None) -> str:
    """Classify a certificate public key or signature algorithm name."""
    if not name:
        return UNKNOWN
    n = name.strip().lower()
    if n.startswith(COMPOSITE_SIG_PREFIXES):
        return HYBRID
    if n.startswith(PQ_SIG_PREFIXES):
        return PQ
    if n.startswith(CLASSICAL_SIG_PREFIXES):
        return CLASSICAL
    return UNKNOWN


def classify_ssh_kex(name: str) -> str:
    if name in SSH_HYBRID_KEX or "mlkem" in name or "sntrup" in name:
        return HYBRID
    if name.startswith(("curve25519", "ecdh-", "diffie-hellman")):
        return CLASSICAL
    return UNKNOWN


def is_quantum_safe(category: str) -> bool:
    return category in (PQ, HYBRID)


# ---------------------------------------------------------------- crypto libraries (phase 5, DEP-001/002)
# library -> (first version with ML-KEM in TLS or as an API, first version with it on by default).
# None = not known yet; confirm against release notes before adding.
LIB_PQ_MIN = {
    "openssl": ("3.5.0", "3.5.0"),      # X25519MLKEM768 in the default TLS groups
    "go": ("1.24", "1.24"),             # crypto/tls X25519MLKEM768 default; crypto/mlkem
    "jdk": ("24", None),                # ML-KEM (JEP 496) and ML-DSA (JEP 497) APIs
    "boringssl": (None, None),
    "bouncycastle": (None, None),
    "nodejs": (None, None),
    "dotnet": (None, None),
    "rustls": (None, None),
    "python-cryptography": (None, None),
}
