"""The rule catalogue: every case pq-scan reports, with severity and recommendation.

This is the single source of truth. `pq_scan.py --list-rules` prints it, and
docs/RULES.md is generated from it. A rule's `phase` says when detection is built; the
catalogue itself is complete from the start.

Evaluation lives in evaluate.py.

Severity: high = fix now, medium = fix soon, low = plan, info = context, pass = good.
"""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("high", "medium", "low", "info", "pass")


@dataclass(frozen=True)
class Rule:
    id: str
    phase: int
    severity: str
    area: str
    title: str
    detect: str
    why: str
    fix: str
    profile: str = "default"          # "default" or "cnsa2"


@dataclass
class Finding:
    rule: Rule
    detail: str = ""             # what was seen, e.g. "negotiated X25519; PQ groups accepted: none"
    level: str = ""              # set only when this finding is less severe than its rule (e.g. hits only in tests)
    where: list[str] = field(default_factory=list)   # one stable key per occurrence, for --baseline (no line numbers)

    @property
    def severity(self) -> str:
        return self.level or self.rule.severity

    def to_dict(self) -> dict:
        r = self.rule
        return {"id": r.id, "severity": self.severity, "area": r.area, "title": r.title,
                "detail": self.detail, "why": r.why, "fix": r.fix, **({"where": self.where} if self.where else {})}


R = Rule
RULES: list[Rule] = [
    # ======================================================== TLS key exchange (phase 1)
    R("KX-001", 1, "high", "tls-kex", "No post-quantum key exchange",
      "No PQ or hybrid group succeeds, whether offered alone or with classical groups.",
      "Traffic recorded today can be decrypted once a large quantum computer exists (harvest now, decrypt later).",
      "Enable X25519MLKEM768 on whatever terminates TLS. OpenSSL 3.5+ and Go 1.24+ offer it by default; "
      "nginx: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` built against OpenSSL 3.5; "
      "Apache: `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1`. On a CDN or load balancer, turn on its PQ option."),
    R("KX-002", 1, "medium", "tls-kex", "PQ supported but not chosen",
      "A PQ group works when offered alone, but the default handshake (PQ and classical offered) ends on a classical group.",
      "Clients that offer both, which is every current browser, still get classical key exchange.",
      "Put the hybrid group first in the server's group preference list."),
    R("KX-003", 1, "medium", "tls-kex", "X25519MLKEM768 missing, other PQ group present",
      "SecP256r1MLKEM768, SecP384r1MLKEM1024 or pure ML-KEM works, but X25519MLKEM768 does not.",
      "Browsers and most libraries send X25519MLKEM768, so they fall back to classical.",
      "Add X25519MLKEM768 alongside the group you already support."),
    R("KX-004", 1, "high", "tls-kex", "Handshake fails when PQ is offered",
      "The default handshake (with an ML-KEM key share) fails, but a classical-only handshake succeeds.",
      "The larger ClientHello (over 1,200 bytes, often two packets) breaks a server or middlebox. Clients with PQ on by default, such as Chrome, may fail or fall back.",
      "Upgrade the TLS terminator, or find the firewall, load balancer or IDS that drops split ClientHellos (see tldr.fail)."),
    R("KX-005", 1, "info", "tls-kex", "Extra round trip for PQ",
      "Offering the PQ group first triggers a HelloRetryRequest.",
      "The server supports PQ but prefers a key share the client didn't send, so the handshake takes one more round trip.",
      "Prefer X25519MLKEM768 in the server so the client's first key share is accepted."),
    R("KX-006", 1, "info", "tls-kex", "Pure ML-KEM accepted",
      "MLKEM768 or MLKEM1024 works without a classical component.",
      "Fine for CNSA 2.0 style deployments. Most guidance still prefers hybrids for general use.",
      "No change needed. Keep a hybrid group available for general clients."),
    R("KX-007", 1, "pass", "tls-kex", "Post-quantum key exchange in use",
      "The default handshake negotiates a hybrid or PQ group.",
      "Recorded sessions are protected against future quantum decryption.",
      "Nothing to do. Check that origins behind a CDN also use it (phase 2)."),

    R("KX-008", 1, "high", "tls-kex", "Only PQ groups that common clients don't offer",
      "The default handshake and the classical-only handshake both fail, but a PQ group offered alone succeeds.",
      "The server is quantum-safe but unreachable for clients that don't offer that exact group (most browsers send only X25519MLKEM768 and classical groups).",
      "Add X25519MLKEM768, and a classical fallback such as X25519 unless every client is known to support PQ."),

    # ======================================================== protocol versions and ciphers (phase 1)
    R("PR-001", 1, "high", "tls-protocol", "TLS 1.3 not supported",
      "A TLS 1.3 handshake fails.",
      "PQ key exchange exists only in TLS 1.3, so this endpoint cannot offer it.",
      "Upgrade the TLS stack and enable TLS 1.3."),
    R("PR-002", 1, "low", "tls-protocol", "TLS 1.2 accepted",
      "A TLS 1.2 handshake succeeds.",
      "Clients that end up on TLS 1.2 always get classical key exchange.",
      "Measure how much traffic still uses TLS 1.2. Move to TLS 1.3-only where your clients allow it."),
    R("PR-003", 1, "high", "tls-protocol", "TLS 1.0 or 1.1 accepted",
      "A TLS 1.0 or 1.1 handshake succeeds.",
      "Deprecated by RFC 8996, and weak against classical attacks, never mind quantum ones.",
      "Disable TLS 1.0 and 1.1."),
    R("PR-004", 1, "high", "tls-protocol", "RSA key transport accepted (no forward secrecy)",
      "A TLS 1.2 handshake succeeds with an RSA key-exchange cipher (kRSA).",
      "Anyone who later gets the server's RSA key, by theft or by quantum computer, can decrypt every recorded session.",
      "Allow only ECDHE (and DHE if you must) cipher suites in TLS 1.2."),
    R("PR-005", 1, "medium", "tls-protocol", "Weak finite-field Diffie-Hellman",
      "A TLS 1.2 DHE handshake uses a group under 2048 bits.",
      "Breakable with classical computing (Logjam).",
      "Disable DHE suites, or use 2048-bit+ ffdhe groups (RFC 7919)."),
    R("PR-006", 1, "high", "tls-protocol", "Broken ciphers accepted",
      "A handshake succeeds with RC4, 3DES, NULL, EXPORT or anonymous suites.",
      "Classically broken. Encryption is meaningless regardless of key exchange.",
      "Remove them from the cipher list."),
    R("PR-007", 1, "info", "tls-protocol", "AES-128 negotiated",
      "The default handshake uses an AES-128 suite.",
      "Grover's algorithm halves the effective strength, but NIST still treats AES-128 as adequate. Only CNSA 2.0 requires AES-256.",
      "No change needed unless you follow CNSA 2.0 (see CN-003)."),

    R("PR-008", 1, "high", "tls-protocol", "Only weakened clients can connect",
      "The default handshake fails, but a probe with legacy settings (old TLS version, SECLEVEL 0, RSA key transport, DHE, weak ciphers) succeeds.",
      "Current browsers and libraries can't connect. Whatever still connects uses weak classical crypto.",
      "Enable TLS 1.3 (and TLS 1.2 with ECDHE), and replace weak keys and DH parameters."),

    # ======================================================== identity: certificates and signatures (phase 1)
    R("ID-001", 1, "low", "tls-identity", "Classical leaf certificate key",
      "The leaf's public key is RSA, ECDSA, EdDSA or DSA.",
      "A quantum computer could forge this identity when it exists. Not a harvest-now risk, but certificates and the software that checks them take years to change. NIST IR 8547 deprecates these algorithms from 2030 and disallows them from 2035.",
      "Public CAs don't yet issue ML-DSA web certificates widely, so plan rather than act: automate issuance (ACME), keep lifetimes short, track CA and browser announcements, and test ML-DSA in a lab. For a private PKI you control, start piloting ML-DSA now."),
    R("ID-002", 1, "low", "tls-identity", "Classical handshake signature",
      "The CertificateVerify signature (`Peer signature type`) is RSA, ECDSA or EdDSA.",
      "This is the signature that proves the server holds the key. It changes together with the leaf key.",
      "Same as ID-001."),
    R("ID-003", 1, "low", "tls-identity", "Classical signature in the chain",
      "An intermediate or the leaf is signed with RSA, ECDSA or EdDSA.",
      "If any signature on the path is classical, the identity is not post-quantum, even with a PQ leaf key.",
      "Same as ID-001. Post-quantum identity needs a PQ chain all the way to the root."),
    R("ID-004", 1, "low", "tls-identity", "Classical trust anchor",
      "The root that signs the top certificate (looked up in the local trust store) has a classical key.",
      "Roots live 20+ years and sit in firmware, devices and trust stores you don't control.",
      "Inventory every system that trusts this root (pq-scan phase 4). Plan the root rollover."),
    R("ID-005", 1, "medium", "tls-identity", "Mixed chain: PQ key signed classically",
      "The leaf (or an intermediate) has an ML-DSA or SLH-DSA key, but a signature above it is classical.",
      "Looks post-quantum but isn't: forging the classical signature forges the identity.",
      "Issue the chain from a PQ (or composite) CA hierarchy."),
    R("ID-006", 1, "pass", "tls-identity", "Post-quantum certificate",
      "The leaf key and every signature in the chain are ML-DSA, SLH-DSA or composite.",
      "The identity resists quantum forgery.",
      "Watch handshake size (ID-007) and client support (clients that can't verify ML-DSA will fail)."),
    R("ID-007", 1, "info", "tls-identity", "Large certificate chain",
      "The certificates sent exceed about 10 KB.",
      "Above the usual initial congestion window (about 14.6 KB), the handshake needs an extra round trip. PQ chains grow fast: an ML-DSA leaf is about 11 times an ECDSA one.",
      "Don't send the root. Trim intermediates. Consider certificate compression (RFC 8879)."),
    R("ID-008", 2, "info", "tls-identity", "Dual certificates (RSA and ECDSA)",
      "Different certificate key types are served depending on the signature algorithms offered.",
      "Every certificate type needs its own PQ plan, and the RSA one is often forgotten.",
      "Include all served certificates in the inventory. Drop RSA if no clients need it."),
    R("ID-009", 2, "low", "tls-identity", "Client certificates required (mTLS) with classical CAs",
      "The server requires a client certificate, or requests one and names the CAs it accepts.",
      "Client identities have the same quantum exposure, and client fleets are slow to update.",
      "Inventory client certificate issuance. Plan PQ for the client CA."),

    # ======================================================== classical hygiene (phase 1)
    R("HY-001", 1, "high", "tls-hygiene", "RSA key under 2048 bits",
      "Any certificate in the chain has an RSA key below 2048 bits.",
      "Breakable with classical computing today.",
      "Reissue with ECDSA P-256 or RSA 3072+."),
    R("HY-002", 1, "high", "tls-hygiene", "SHA-1 or MD5 signature",
      "A non-root certificate is signed with SHA-1 or MD5.",
      "Collisions are practical, and browsers reject these.",
      "Reissue with SHA-256 or stronger."),
    R("HY-003", 1, "high", "tls-hygiene", "Certificate expired or not yet valid",
      "The current time is outside a certificate's validity period.",
      "Clients reject the connection.",
      "Renew, and automate renewal."),
    R("HY-004", 1, "medium", "tls-hygiene", "Certificate expires within 30 days",
      "The leaf or an intermediate expires within 30 days (`--expiry-days`).",
      "Outage risk.",
      "Renew. Automate renewal with ACME."),
    R("HY-005", 1, "high", "tls-hygiene", "Certificate verification failed",
      "OpenSSL verification fails: untrusted root, incomplete chain or hostname mismatch.",
      "Clients that verify will refuse. Clients that don't verify can be intercepted.",
      "Fix the chain (send the intermediates) or the name. The reason is in the finding."),
    R("HY-006", 1, "medium", "tls-hygiene", "Leaf validity over 398 days",
      "The leaf's validity period exceeds 398 days.",
      "Public CAs can't issue these. Long lifetimes also slow any algorithm migration.",
      "Use short-lived, automatically renewed certificates. That is the crypto-agility PQ migration needs."),

    # ======================================================== scan errors (phase 1)
    R("ER-001", 1, "info", "scan", "Name does not resolve", "DNS lookup fails.", "The target can't be scanned.", "Check the hostname."),
    R("ER-002", 1, "info", "scan", "Connection failed", "Connection refused or timed out.", "The target can't be scanned.", "Check the host, port and firewall. Scan from where clients connect."),
    R("ER-003", 1, "info", "scan", "Not a TLS endpoint", "TCP connects but no TLS handshake.", "Wrong port, or STARTTLS needed.",
      "Use the TLS port, or a STARTTLS scheme such as smtp:// or imap://."),
    R("ER-004", 2, "info", "scan", "Unexpected response", "An HTTP error, a non-JSON document, or a DNS error other than NXDOMAIN.",
      "The target can't be checked.", "The detail says what came back."),
    R("ER-005", 4, "info", "scan", "Some items could not be read",
      "Folders or files without read permission, keystores whose password isn't known, formats not decoded (BKS), or no trust stores found.",
      "Whatever is inside wasn't inventoried, so the result is incomplete.",
      "Run as the owner (or with sudo), or set PQSCAN_KEYSTORE_PASS for keystores."),

    # ======================================================== CNSA 2.0 profile (phase 1, --profile cnsa2)
    R("CN-001", 1, "high", "tls-kex", "Key exchange below CNSA 2.0",
      "No ML-KEM-1024 based group (MLKEM1024, SecP384r1MLKEM1024, X448MLKEM1024) succeeds when a CNSA 2.0 client offers it.",
      "CNSA 2.0 requires ML-KEM-1024 for key establishment.", "Offer SecP384r1MLKEM1024 or MLKEM1024.", "cnsa2"),
    R("CN-002", 1, "high", "tls-identity", "Signature below CNSA 2.0", "The leaf or chain doesn't use ML-DSA-87.",
      "CNSA 2.0 requires ML-DSA-87 for signatures.", "Issue the chain with ML-DSA-87.", "cnsa2"),
    R("CN-003", 1, "medium", "tls-protocol", "Cipher below CNSA 2.0", "The negotiated suite isn't AES-256 (with SHA-384).",
      "CNSA 2.0 requires AES-256.", "Prefer TLS_AES_256_GCM_SHA384.", "cnsa2"),

    # ======================================================== more TLS endpoints (phase 2)
    R("EP-001", 2, "info", "tls-endpoint", "Edge and origin differ",
      "The origin (scanned by IP with the real SNI) negotiates differently from the CDN edge.",
      "PQ at the edge doesn't protect the CDN-to-origin hop.",
      "Enable PQ on the origin too, or on the CDN's origin connections."),
    R("EP-002", 2, "info", "tls-endpoint", "HTTP/3 (QUIC) differs from TCP",
      "A QUIC handshake (h3) negotiates a different group from TLS over TCP.",
      "Some clients use HTTP/3 and get a different key exchange.",
      "Enable PQ in the QUIC stack too."),
    R("EP-003", 2, "info", "tls-endpoint", "Default certificate without SNI",
      "A handshake without SNI returns a different certificate or fails.",
      "Old clients and scanners see a different identity.",
      "Check the default virtual host's certificate."),
    R("EP-004", 2, "medium", "tls-endpoint", "STARTTLS service without PQ",
      "SMTP, IMAP, POP3, LDAP, FTP, XMPP or Postgres after STARTTLS: same checks as KX and ID.",
      "Mail and directory traffic is a long-lived harvest target.",
      "Same as KX-001, on the mail or directory server's TLS stack."),
    R("EP-005", 2, "low", "token-signing", "Classical token signing keys (JWKS)",
      "OIDC discovery or JWKS lists RS256, ES256 or EdDSA keys.",
      "Token signatures could be forged by a future quantum computer. Rotation reaches every relying party.",
      "Inventory relying parties, keep key rotation automated, track JOSE ML-DSA standardisation."),
    R("EP-006", 2, "low", "dns", "Classical DNSSEC algorithms",
      "DNSKEY records use RSA or ECDSA (algorithm 8, 13 and so on).",
      "DNSSEC has no standard PQ algorithm yet. Responses are size-limited, which makes PQ hard.",
      "Plan only. Follow IETF DNSOP work."),

    R("EP-007", 2, "high", "token-signing", "Weak or unsafe token signing setup",
      "A JWKS publishes a symmetric (oct) key or an RSA key under 2048 bits, or OIDC discovery advertises the `none` algorithm.",
      "Classical problems now: a published symmetric key lets anyone mint tokens; `none` means unsigned tokens.",
      "Remove symmetric keys from the JWKS, rotate RSA keys to 2048+ (or ES256), and drop `none`."),
    R("EP-008", 2, "medium", "dns", "Deprecated DNSSEC algorithm",
      "A DNSKEY or DS uses RSAMD5, DSA, RSASHA1, RSASHA1-NSEC3-SHA1 or ECC-GOST.",
      "Validators are dropping these; a zone signed only with them is treated as unsigned.",
      "Roll the zone to ECDSAP256SHA256 (13) or ED25519 (15)."),
    R("EP-009", 2, "info", "dns", "DNSSEC not in effect",
      "The zone has no DNSKEY, or has DNSKEYs but no DS record in the parent zone.",
      "Without a DS in the parent, resolvers never validate the signatures, so the keys protect nothing. Not a quantum issue, but worth knowing.",
      "If you want DNSSEC: enable signing at your DNS provider and add the DS record it shows at your registrar."),
    R("EP-010", 2, "pass", "token-signing", "Post-quantum token signing keys",
      "Every key in the JWKS is ML-DSA or SLH-DSA.",
      "Tokens resist quantum forgery.",
      "Check that every relying party can verify these algorithms."),

    # ======================================================== SSH (phase 3)
    R("SSH-001", 3, "high", "ssh", "No post-quantum SSH key exchange",
      "The server's KEXINIT lists neither mlkem768x25519-sha256 nor sntrup761x25519-sha512 (or the local ssh client is older than OpenSSH 9.0).",
      "SSH sessions (including the data they carry) can be recorded and decrypted later.",
      "Upgrade to OpenSSH 9.0+ (sntrup761x25519) or 9.9+ (mlkem768x25519, the default from 10.0)."),
    R("SSH-008", 3, "pass", "ssh", "Post-quantum SSH key exchange available",
      "The server offers (or the local client prefers) mlkem768x25519-sha256 or sntrup761x25519-sha512.",
      "Clients that support it (OpenSSH 9.0+) get a post-quantum key exchange.",
      "Nothing to do. Keep OpenSSH current: 10.0 made mlkem768x25519 the default."),
    R("SSH-009", 3, "medium", "ssh", "Terrapin attack not mitigated",
      "chacha20-poly1305, or a CBC cipher with an -etm MAC, is offered without the strict key exchange marker (kex-strict-s-v00).",
      "CVE-2023-48795 lets an attacker on the path drop messages at the start of the session.",
      "Upgrade to OpenSSH 9.6+ (or a patched SSH library), which negotiates strict key exchange."),
    R("SSH-010", 3, "medium", "ssh", "SSH private key without a passphrase",
      "A private key file in the scanned directory is not encrypted.",
      "Whoever copies the file can use the key. A classical risk now, whatever the algorithm.",
      "Add a passphrase (`ssh-keygen -p -f KEY`), use an agent, or move to a hardware-backed key (sk- types)."),
    R("SSH-002", 3, "high", "ssh", "Weak SSH key exchange",
      "diffie-hellman-group1-sha1, group14-sha1 or group-exchange-sha1 offered.",
      "Classically weak.", "Remove them from KexAlgorithms."),
    R("SSH-003", 3, "low", "ssh", "Classical SSH host keys",
      "Host keys are RSA, ECDSA or Ed25519 (no PQ host key standard is widely deployed).",
      "A future quantum computer could impersonate the server.",
      "Plan only. Prefer Ed25519 now, and track PQ host key support in OpenSSH."),
    R("SSH-004", 3, "high", "ssh", "Weak SSH host key or signature",
      "ssh-dss host key, or ssh-rsa (SHA-1) as the only RSA signature.",
      "Classically weak.", "Use Ed25519, or rsa-sha2-256/512."),
    R("SSH-005", 3, "medium", "ssh", "Weak SSH ciphers or MACs",
      "CBC, 3DES, arcfour, hmac-sha1, hmac-md5 or umac-64 offered.",
      "Classically weak.", "Remove them from Ciphers and MACs."),
    R("SSH-006", 3, "medium", "ssh", "Client or server config disables PQ",
      "`KexAlgorithms` in ssh_config or sshd_config (or the client's effective setting from `ssh -G`) leaves out the hybrid algorithms.",
      "An explicit list made before PQ existed silently turns it off.",
      "Add mlkem768x25519-sha256 and sntrup761x25519-sha512 first, or remove the override."),
    R("SSH-007", 3, "low", "ssh", "Old-style user keys",
      "User keys are RSA under 3072 bits or DSA.",
      "Weak classically, and still quantum-vulnerable at any size.",
      "Rotate to Ed25519, and plan for PQ keys once OpenSSH supports them."),

    # ======================================================== files, keystores and trust stores (phase 4)
    R("INV-001", 4, "low", "inventory", "Classical certificates and keys on disk",
      "PEM, DER, PKCS#1, PKCS#8 and OpenSSH key files under the given paths: key type, size, signature, expiry, owner path.",
      "The inventory every migration plan starts from.",
      "Record owner and lifetime. Prioritise long-lived and widely trusted keys."),
    R("INV-002", 4, "medium", "inventory", "Private CA with a classical root",
      "A CA certificate (basicConstraints CA:TRUE) with an RSA or ECDSA key and a long lifetime.",
      "Every system that trusts it has to change. Starting late is the main risk.",
      "Plan a PQ or composite hierarchy and pilot ML-DSA issuance. Private PKI can move before the public web."),
    R("INV-003", 4, "low", "keystore", "Classical entries in Java and other keystores",
      "JKS, JCEKS, PKCS#12 (.p12/.pfx) and BKS: every key and certificate entry, read with a password from `--keystore-pass` or an environment variable.",
      "Application keys and trusted certificates often live only in keystores, where file scans can't see them.",
      "Inventory entries per application. JDK 24+ can generate and use ML-DSA and ML-KEM keys for a pilot."),
    R("INV-004", 4, "medium", "keystore", "Legacy keystore format",
      "JKS or JCEKS format, or PKCS#12 using RC2/3DES/SHA-1 encryption.",
      "Weak classical protection of the private keys inside.",
      "Convert to PKCS#12 with AES-256 and PBKDF2 (`keytool -importkeystore -deststoretype pkcs12`)."),
    R("INV-005", 4, "info", "trust-store", "Trust store roots by algorithm",
      "OS and runtime trust stores (Linux ca-certificates, Java cacerts, NSS/Firefox, Windows and macOS stores, container CA bundles): roots by key type and expiry.",
      "Every trust store has to accept PQ roots before PQ server certificates can be used. Some are frozen in images and devices.",
      "Know which stores you control and how they're updated. Rebuild images regularly."),
    R("INV-006", 4, "medium", "inventory", "Unencrypted private keys",
      "Private key files with no passphrase, or readable by other users.",
      "Classical risk now: whoever copies the file has the key.",
      "Move keys to a secrets manager, KMS or HSM, or at least encrypt and restrict them."),
    R("INV-007", 4, "low", "inventory", "Kubernetes TLS secrets and issuers",
      "kubernetes.io/tls secrets, cert-manager Issuers and Certificates, and service mesh CAs (Istio, Linkerd): algorithms and expiry.",
      "Cluster-internal TLS doesn't show up in external scans.",
      "Same as INV-001. Check that issuers and the mesh CA can move to ML-DSA."),
    R("INV-008", 4, "low", "inventory", "Container images",
      "Certificates, keys, CA bundles and the bundled OpenSSL version inside image layers.",
      "Images freeze old crypto libraries and trust stores long after the host is updated.",
      "Rebuild on current base images. Add image scanning to CI."),
    R("INV-009", 4, "low", "inventory", "PGP/GPG keys",
      "Public and secret keyrings: RSA, DSA, ECC keys and expiry.",
      "Signed and encrypted mail and files are long-lived harvest targets.",
      "Inventory. Track OpenPGP PQC (ML-KEM and ML-DSA) support in GnuPG and Sequoia."),
    R("INV-010", 4, "pass", "inventory", "Post-quantum keys or certificates found",
      "ML-DSA, SLH-DSA or ML-KEM keys and certificates, PQ or composite PGP keys, or an OpenSSL 3.5+ library in an image.",
      "These are already quantum-safe.",
      "Nothing to do. Keep them; check that everything that must read them can."),
    R("INV-011", 4, "medium", "inventory", "Keystore with a default password",
      "A keystore holding private keys opens with an empty password or a well-known one (changeit, changeme, password).",
      "Anyone who copies the file can use its keys. A classical risk now, whatever the algorithms.",
      "Set a strong password (`keytool -storepasswd`, or re-export the PKCS#12), and keep it in a secrets manager."),
    R("INV-012", 4, "low", "inventory", "Expired certificates still on disk",
      "Certificates past their expiry, outside trust stores.",
      "Clutter that hides what is in use, and a sign the owner may be gone.",
      "Delete them, or find out what still loads them."),
    R("INV-013", 4, "low", "inventory", "Out-of-date trust store",
      "A trust store copy still holds roots that have expired: a sign it isn't updated with the system store.",
      "An expired root can't validate new certificates, so it isn't a risk by itself. But a stale copy also misses newer roots and later distrust decisions, and it will miss post-quantum roots when they arrive.",
      "Update whatever ships that copy (the OS package, pip install -U certifi, the JDK), or point the program at the system store."),

    # ======================================================== code, dependencies and config (phase 5)
    R("CODE-001", 5, "low", "code", "Classical public-key crypto in code",
      "Use of RSA, ECDSA, ECDH, DH and DSA APIs in Java, Python, Go, JavaScript/TypeScript, C#, C/C++, Rust and PHP "
      "(e.g. KeyPairGenerator.getInstance(\"RSA\"), crypto/ecdsa, generateKeyPair('rsa'), RSA.Create()).",
      "Each call site has to change. Hard-coded algorithms block crypto-agility.",
      "Route crypto through one configurable layer, then switch algorithms there."),
    R("CODE-002", 5, "medium", "code", "Code that pins TLS groups or disables PQ",
      "Explicit group or curve lists without a PQ group: Go tls.Config CurvePreferences, Java jdk.tls.namedGroups, "
      "Node ecdhCurve, Python set_ecdh_curve, OpenSSL SSL_CTX_set1_groups.",
      "A list written before PQ existed turns it off even after the library supports it.",
      "Remove the override (library defaults now include X25519MLKEM768), or put the hybrid group first."),
    R("CODE-003", 5, "high", "code", "Broken or weak crypto in code",
      "MD5 or SHA-1 for signatures or passwords, DES, 3DES, RC4, ECB mode, RSA PKCS#1 v1.5 encryption, RSA keys under 2048 bits, static IVs.",
      "Classically weak now.",
      "Replace with AES-GCM, SHA-256+, RSA-OAEP or (better) hybrid KEM-based encryption, and proper password hashing."),
    R("CODE-004", 5, "high", "code", "Private keys committed to source",
      "PEM, PKCS#8 or OpenSSH private keys, keystores, or JWK private keys in the repository or its history.",
      "Anyone with repo access has the key.",
      "Revoke and rotate the key, remove it from history, and keep keys in a secrets manager."),
    R("CODE-005", 5, "pass", "code", "Post-quantum crypto in code or dependencies",
      "ML-KEM, ML-DSA or SLH-DSA APIs, X25519MLKEM768, or a PQ library (liboqs, @noble/post-quantum, CIRCL, "
      "Go crypto/mlkem), or a runtime whose TLS uses ML-KEM by default (OpenSSL 3.5+, Go 1.24+).",
      "Already quantum-safe, or ready to be.",
      "Nothing to do. Check that every peer it talks to can follow."),
    R("CODE-006", 5, "info", "code", "MD5 or SHA-1 hashing",
      "MD5 or SHA-1 digests whose purpose can't be told from the code.",
      "Fine for checksums and cache keys; broken for signatures, certificates and passwords.",
      "Check what each one is for. Use SHA-256+ for anything security-relevant, and a password hash (Argon2, scrypt, bcrypt) for passwords."),
    R("DEP-001", 5, "medium", "dependency", "Crypto library without PQ support",
      "Lockfiles, SBOMs and package lists: OpenSSL < 3.5, Go < 1.24, JDK < 24, and other libraries older than their FIPS 203/204 release "
      "(version table in code.py; Dockerfile base images map to the OpenSSL their distribution ships).",
      "PQ can't be turned on until the library supports it.",
      "Upgrade. Where you can't, terminate TLS in front of the service with a PQ-capable proxy."),
    R("DEP-002", 5, "info", "dependency", "Crypto library with PQ support but old defaults",
      "The library supports ML-KEM, but the version in use doesn't enable it by default.",
      "PQ is available but needs explicit configuration.",
      "Enable it in config, or upgrade to a version where it's the default."),
    R("CFG-001", 5, "medium", "config", "Web server or proxy config without PQ",
      "nginx ssl_ecdh_curve, Apache SSLOpenSSLConfCmd Groups, HAProxy curves, Envoy ecdh_curves, Traefik curvePreferences, "
      "Caddy curves: lists that leave out X25519MLKEM768.",
      "Same as CODE-002, in config. Often copied from old hardening guides.",
      "Add X25519MLKEM768 first, or remove the list to take the library default."),
    R("CFG-002", 5, "high", "config", "Config enables legacy TLS or weak ciphers",
      "ssl_protocols/SSLProtocol/MinProtocol allowing TLS 1.0 or 1.1, cipher lists with kRSA, 3DES, RC4 or NULL.",
      "Classically weak now (PR-003/004/006 seen in config, before deployment).",
      "Fix the config: TLS 1.2+ with ECDHE only, TLS 1.3 preferred."),
    R("CFG-003", 5, "medium", "config", "Runtime crypto policy without PQ",
      "openssl.cnf Groups/MinProtocol, Java java.security (jdk.tls.namedGroups, disabledAlgorithms), and system crypto policies (RHEL update-crypto-policies).",
      "System-wide settings override what applications would otherwise do.",
      "Add PQ groups to the policy. On RHEL, use a policy that enables ML-KEM."),
    R("CFG-004", 5, "medium", "iac", "Infrastructure as code with non-PQ TLS policies",
      "Terraform, CloudFormation, Bicep and Helm: load balancer, API gateway and CDN TLS policy names and minimum versions.",
      "Cloud load balancers only negotiate PQ when their TLS policy allows it.",
      "Select the provider's TLS 1.3 policy that includes ML-KEM, where one exists."),
    R("CFG-005", 5, "medium", "vpn", "VPN without post-quantum key exchange",
      "IPsec/IKEv2 configs (strongSwan, Libreswan) without an ML-KEM additional key exchange (RFC 9370). WireGuard without a preshared key. OpenVPN TLS settings.",
      "VPN tunnels carry bulk internal traffic, a prime harvest target.",
      "IKEv2: add an ML-KEM additional key exchange. WireGuard: add per-peer preshared keys, distributed securely, as an interim measure."),

    # ======================================================== cloud, key management and signing (phase 6)
    R("CLD-001", 6, "low", "kms", "Classical keys in cloud KMS or HSM",
      "AWS KMS, Azure Key Vault, Google Cloud KMS and PKCS#11 HSMs: asymmetric key specs (RSA, ECC), usage, rotation.",
      "Signing and key-wrapping keys often live for years.",
      "Inventory. Where the provider or HSM offers ML-DSA or ML-KEM keys, pilot them for new keys."),
    R("CLD-002", 6, "low", "cloud-certs", "Cloud-managed certificates",
      "AWS ACM, Azure Key Vault certificates, Google Certificate Manager: key algorithm, expiry, where attached.",
      "Managed certificates are easy to forget in an inventory.",
      "Include them in the inventory. They switch to PQ when the provider does."),
    R("CLD-003", 6, "medium", "cloud-tls", "Live load balancer or CDN TLS policy without PQ",
      "Through the provider API: the TLS policy attached to each listener, gateway or distribution.",
      "Catches drift from what the infrastructure code says (CFG-004).",
      "Switch to a PQ-capable TLS policy."),
    R("CLD-004", 6, "low", "secrets", "Keys in secrets managers",
      "Vault, AWS Secrets Manager, Azure Key Vault secrets and GCP Secret Manager holding PEM, JWK or keystore material.",
      "Keys stored as secrets are invisible to KMS inventories.",
      "Inventory. Move signing keys into KMS or HSM where possible."),
    R("SIG-001", 6, "medium", "signing", "Classical firmware and software signing keys",
      "Code signing certificates and keys: Authenticode, Apple, JAR, Android APK, RPM/DEB repository keys, cosign/Sigstore, container image signing.",
      "Signatures are verified for the life of the device or package. CNSA 2.0 puts software and firmware signing first.",
      "Plan PQ signing (ML-DSA, or LMS/XMSS for firmware) and dual-sign during the transition."),
    R("SIG-002", 6, "low", "signing", "Classical document and email signing",
      "S/MIME certificates, PDF signing certificates and document timestamping.",
      "Signed documents must stay verifiable for years.",
      "Inventory. Plan long-term validation (re-timestamping) and PQ certificates when the CAs offer them."),
    R("SIG-003", 6, "low", "token-signing", "Classical SAML signing certificates",
      "SAML IdP and SP metadata: signing and encryption certificates.",
      "Federation trust is configured by hand at every partner, so it's slow to rotate.",
      "Inventory partners. Automate metadata refresh so a rollover is cheap."),
    R("SIG-004", 6, "pass", "signing", "Post-quantum signing in place",
      "Artifacts, certificates or keys that sign with ML-DSA, SLH-DSA or a composite.",
      "These signatures stay trustworthy after a quantum computer arrives.",
      "Nothing to do. Make sure every verifier can check them."),
    R("CLD-006", 6, "info", "cloud", "Cloud services not checked",
      "Services that are switched off (API not enabled, billing off, region not opted in) in the project or account.",
      "Nothing can be stored in a service that is off, so there is nothing to inventory there.",
      "Nothing to do. If you expected keys there, check you scanned the right project, subscription or region."),
    R("CLD-005", 6, "pass", "cloud", "Post-quantum keys or TLS policies in the cloud",
      "KMS or HSM keys with ML-DSA or ML-KEM specs, or load balancer TLS policies that include ML-KEM.",
      "Already quantum-safe.",
      "Nothing to do. Use them as the template for new keys and listeners."),
]

BY_ID = {r.id: r for r in RULES}
assert len(BY_ID) == len(RULES), "duplicate rule id"
assert all(r.severity in SEVERITIES for r in RULES)


def rules(phase: int | None = None, profile: str = "default") -> list[Rule]:
    out = [r for r in RULES if r.profile in ("default", profile)]
    return [r for r in out if phase is None or r.phase <= phase]


def rules_markdown() -> str:
    lines = ["# pq-scan rules", "", "Generated from `pqscan/rules.py`. Do not edit by hand.", ""]
    for phase in sorted({r.phase for r in RULES}):
        lines += [f"## Phase {phase}", ""]
        for r in (x for x in RULES if x.phase == phase):
            prof = " (CNSA 2.0 profile)" if r.profile == "cnsa2" else ""
            lines += [f"### {r.id} · {r.severity} · {r.title}{prof}", "",
                      f"- **Detect:** {r.detect}", f"- **Why it matters:** {r.why}",
                      f"- **Fix:** {r.fix}", ""]
    return "\n".join(lines)
