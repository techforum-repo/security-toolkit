# pq-scan rules

Generated from `pqscan/rules.py`. Do not edit by hand.

## Phase 1

### KX-001 · high · No post-quantum key exchange

- **Detect:** No PQ or hybrid group succeeds, whether offered alone or with classical groups.
- **Why it matters:** Traffic recorded today can be decrypted once a large quantum computer exists (harvest now, decrypt later).
- **Fix:** Enable X25519MLKEM768 on whatever terminates TLS. OpenSSL 3.5+ and Go 1.24+ offer it by default; nginx: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` built against OpenSSL 3.5; Apache: `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1`. On a CDN or load balancer, turn on its PQ option.

### KX-002 · medium · PQ supported but not chosen

- **Detect:** A PQ group works when offered alone, but the default handshake (PQ and classical offered) ends on a classical group.
- **Why it matters:** Clients that offer both, which is every current browser, still get classical key exchange.
- **Fix:** Put the hybrid group first in the server's group preference list.

### KX-003 · medium · X25519MLKEM768 missing, other PQ group present

- **Detect:** SecP256r1MLKEM768, SecP384r1MLKEM1024 or pure ML-KEM works, but X25519MLKEM768 does not.
- **Why it matters:** Browsers and most libraries send X25519MLKEM768, so they fall back to classical.
- **Fix:** Add X25519MLKEM768 alongside the group you already support.

### KX-004 · high · Handshake fails when PQ is offered

- **Detect:** The default handshake (with an ML-KEM key share) fails, but a classical-only handshake succeeds.
- **Why it matters:** The larger ClientHello (over 1,200 bytes, often two packets) breaks a server or middlebox. Clients with PQ on by default, such as Chrome, may fail or fall back.
- **Fix:** Upgrade the TLS terminator, or find the firewall, load balancer or IDS that drops split ClientHellos (see tldr.fail).

### KX-005 · info · Extra round trip for PQ

- **Detect:** Offering the PQ group first triggers a HelloRetryRequest.
- **Why it matters:** The server supports PQ but prefers a key share the client didn't send, so the handshake takes one more round trip.
- **Fix:** Prefer X25519MLKEM768 in the server so the client's first key share is accepted.

### KX-006 · info · Pure ML-KEM accepted

- **Detect:** MLKEM768 or MLKEM1024 works without a classical component.
- **Why it matters:** Fine for CNSA 2.0 style deployments. Most guidance still prefers hybrids for general use.
- **Fix:** No change needed. Keep a hybrid group available for general clients.

### KX-007 · pass · Post-quantum key exchange in use

- **Detect:** The default handshake negotiates a hybrid or PQ group.
- **Why it matters:** Recorded sessions are protected against future quantum decryption.
- **Fix:** Nothing to do. Check that origins behind a CDN also use it (phase 2).

### KX-008 · high · Only PQ groups that common clients don't offer

- **Detect:** The default handshake and the classical-only handshake both fail, but a PQ group offered alone succeeds.
- **Why it matters:** The server is quantum-safe but unreachable for clients that don't offer that exact group (most browsers send only X25519MLKEM768 and classical groups).
- **Fix:** Add X25519MLKEM768, and a classical fallback such as X25519 unless every client is known to support PQ.

### PR-001 · high · TLS 1.3 not supported

- **Detect:** A TLS 1.3 handshake fails.
- **Why it matters:** PQ key exchange exists only in TLS 1.3, so this endpoint cannot offer it.
- **Fix:** Upgrade the TLS stack and enable TLS 1.3.

### PR-002 · low · TLS 1.2 accepted

- **Detect:** A TLS 1.2 handshake succeeds.
- **Why it matters:** Clients that end up on TLS 1.2 always get classical key exchange.
- **Fix:** Measure how much traffic still uses TLS 1.2. Move to TLS 1.3-only where your clients allow it.

### PR-003 · high · TLS 1.0 or 1.1 accepted

- **Detect:** A TLS 1.0 or 1.1 handshake succeeds.
- **Why it matters:** Deprecated by RFC 8996, and weak against classical attacks, never mind quantum ones.
- **Fix:** Disable TLS 1.0 and 1.1.

### PR-004 · high · RSA key transport accepted (no forward secrecy)

- **Detect:** A TLS 1.2 handshake succeeds with an RSA key-exchange cipher (kRSA).
- **Why it matters:** Anyone who later gets the server's RSA key, by theft or by quantum computer, can decrypt every recorded session.
- **Fix:** Allow only ECDHE (and DHE if you must) cipher suites in TLS 1.2.

### PR-005 · medium · Weak finite-field Diffie-Hellman

- **Detect:** A TLS 1.2 DHE handshake uses a group under 2048 bits.
- **Why it matters:** Breakable with classical computing (Logjam).
- **Fix:** Disable DHE suites, or use 2048-bit+ ffdhe groups (RFC 7919).

### PR-006 · high · Broken ciphers accepted

- **Detect:** A handshake succeeds with RC4, 3DES, NULL, EXPORT or anonymous suites.
- **Why it matters:** Classically broken. Encryption is meaningless regardless of key exchange.
- **Fix:** Remove them from the cipher list.

### PR-007 · info · AES-128 negotiated

- **Detect:** The default handshake uses an AES-128 suite.
- **Why it matters:** Grover's algorithm halves the effective strength, but NIST still treats AES-128 as adequate. Only CNSA 2.0 requires AES-256.
- **Fix:** No change needed unless you follow CNSA 2.0 (see CN-003).

### PR-008 · high · Only weakened clients can connect

- **Detect:** The default handshake fails, but a probe with legacy settings (old TLS version, SECLEVEL 0, RSA key transport, DHE, weak ciphers) succeeds.
- **Why it matters:** Current browsers and libraries can't connect. Whatever still connects uses weak classical crypto.
- **Fix:** Enable TLS 1.3 (and TLS 1.2 with ECDHE), and replace weak keys and DH parameters.

### ID-001 · low · Classical leaf certificate key

- **Detect:** The leaf's public key is RSA, ECDSA, EdDSA or DSA.
- **Why it matters:** A quantum computer could forge this identity when it exists. Not a harvest-now risk, but certificates and the software that checks them take years to change. NIST IR 8547 deprecates these algorithms from 2030 and disallows them from 2035.
- **Fix:** Public CAs don't yet issue ML-DSA web certificates widely, so plan rather than act: automate issuance (ACME), keep lifetimes short, track CA and browser announcements, and test ML-DSA in a lab. For a private PKI you control, start piloting ML-DSA now.

### ID-002 · low · Classical handshake signature

- **Detect:** The CertificateVerify signature (`Peer signature type`) is RSA, ECDSA or EdDSA.
- **Why it matters:** This is the signature that proves the server holds the key. It changes together with the leaf key.
- **Fix:** Same as ID-001.

### ID-003 · low · Classical signature in the chain

- **Detect:** An intermediate or the leaf is signed with RSA, ECDSA or EdDSA.
- **Why it matters:** If any signature on the path is classical, the identity is not post-quantum, even with a PQ leaf key.
- **Fix:** Same as ID-001. Post-quantum identity needs a PQ chain all the way to the root.

### ID-004 · low · Classical trust anchor

- **Detect:** The root that signs the top certificate (looked up in the local trust store) has a classical key.
- **Why it matters:** Roots live 20+ years and sit in firmware, devices and trust stores you don't control.
- **Fix:** Inventory every system that trusts this root (pq-scan phase 4). Plan the root rollover.

### ID-005 · medium · Mixed chain: PQ key signed classically

- **Detect:** The leaf (or an intermediate) has an ML-DSA or SLH-DSA key, but a signature above it is classical.
- **Why it matters:** Looks post-quantum but isn't: forging the classical signature forges the identity.
- **Fix:** Issue the chain from a PQ (or composite) CA hierarchy.

### ID-006 · pass · Post-quantum certificate

- **Detect:** The leaf key and every signature in the chain are ML-DSA, SLH-DSA or composite.
- **Why it matters:** The identity resists quantum forgery.
- **Fix:** Watch handshake size (ID-007) and client support (clients that can't verify ML-DSA will fail).

### ID-007 · info · Large certificate chain

- **Detect:** The certificates sent exceed about 10 KB.
- **Why it matters:** Above the usual initial congestion window (about 14.6 KB), the handshake needs an extra round trip. PQ chains grow fast: an ML-DSA leaf is about 11 times an ECDSA one.
- **Fix:** Don't send the root. Trim intermediates. Consider certificate compression (RFC 8879).

### HY-001 · high · RSA key under 2048 bits

- **Detect:** Any certificate in the chain has an RSA key below 2048 bits.
- **Why it matters:** Breakable with classical computing today.
- **Fix:** Reissue with ECDSA P-256 or RSA 3072+.

### HY-002 · high · SHA-1 or MD5 signature

- **Detect:** A non-root certificate is signed with SHA-1 or MD5.
- **Why it matters:** Collisions are practical, and browsers reject these.
- **Fix:** Reissue with SHA-256 or stronger.

### HY-003 · high · Certificate expired or not yet valid

- **Detect:** The current time is outside a certificate's validity period.
- **Why it matters:** Clients reject the connection.
- **Fix:** Renew, and automate renewal.

### HY-004 · medium · Certificate expires within 30 days

- **Detect:** The leaf or an intermediate expires within 30 days (`--expiry-days`).
- **Why it matters:** Outage risk.
- **Fix:** Renew. Automate renewal with ACME.

### HY-005 · high · Certificate verification failed

- **Detect:** OpenSSL verification fails: untrusted root, incomplete chain or hostname mismatch.
- **Why it matters:** Clients that verify will refuse. Clients that don't verify can be intercepted.
- **Fix:** Fix the chain (send the intermediates) or the name. The reason is in the finding.

### HY-006 · medium · Leaf validity over 398 days

- **Detect:** The leaf's validity period exceeds 398 days.
- **Why it matters:** Public CAs can't issue these. Long lifetimes also slow any algorithm migration.
- **Fix:** Use short-lived, automatically renewed certificates. That is the crypto-agility PQ migration needs.

### ER-001 · info · Name does not resolve

- **Detect:** DNS lookup fails.
- **Why it matters:** The target can't be scanned.
- **Fix:** Check the hostname.

### ER-002 · info · Connection failed

- **Detect:** Connection refused or timed out.
- **Why it matters:** The target can't be scanned.
- **Fix:** Check the host, port and firewall. Scan from where clients connect.

### ER-003 · info · Not a TLS endpoint

- **Detect:** TCP connects but no TLS handshake.
- **Why it matters:** Wrong port, or STARTTLS needed.
- **Fix:** Use the TLS port, or a STARTTLS scheme such as smtp:// or imap://.

### CN-001 · high · Key exchange below CNSA 2.0 (CNSA 2.0 profile)

- **Detect:** No ML-KEM-1024 based group (MLKEM1024, SecP384r1MLKEM1024, X448MLKEM1024) succeeds when a CNSA 2.0 client offers it.
- **Why it matters:** CNSA 2.0 requires ML-KEM-1024 for key establishment.
- **Fix:** Offer SecP384r1MLKEM1024 or MLKEM1024.

### CN-002 · high · Signature below CNSA 2.0 (CNSA 2.0 profile)

- **Detect:** The leaf or chain doesn't use ML-DSA-87.
- **Why it matters:** CNSA 2.0 requires ML-DSA-87 for signatures.
- **Fix:** Issue the chain with ML-DSA-87.

### CN-003 · medium · Cipher below CNSA 2.0 (CNSA 2.0 profile)

- **Detect:** The negotiated suite isn't AES-256 (with SHA-384).
- **Why it matters:** CNSA 2.0 requires AES-256.
- **Fix:** Prefer TLS_AES_256_GCM_SHA384.

## Phase 2

### ID-008 · info · Dual certificates (RSA and ECDSA)

- **Detect:** Different certificate key types are served depending on the signature algorithms offered.
- **Why it matters:** Every certificate type needs its own PQ plan, and the RSA one is often forgotten.
- **Fix:** Include all served certificates in the inventory. Drop RSA if no clients need it.

### ID-009 · low · Client certificates required (mTLS) with classical CAs

- **Detect:** The server requires a client certificate, or requests one and names the CAs it accepts.
- **Why it matters:** Client identities have the same quantum exposure, and client fleets are slow to update.
- **Fix:** Inventory client certificate issuance. Plan PQ for the client CA.

### ER-004 · info · Unexpected response

- **Detect:** An HTTP error, a non-JSON document, or a DNS error other than NXDOMAIN.
- **Why it matters:** The target can't be checked.
- **Fix:** The detail says what came back.

### EP-001 · info · Edge and origin differ

- **Detect:** The origin (scanned by IP with the real SNI) negotiates differently from the CDN edge.
- **Why it matters:** PQ at the edge doesn't protect the CDN-to-origin hop.
- **Fix:** Enable PQ on the origin too, or on the CDN's origin connections.

### EP-002 · info · HTTP/3 (QUIC) differs from TCP

- **Detect:** A QUIC handshake (h3) negotiates a different group from TLS over TCP.
- **Why it matters:** Some clients use HTTP/3 and get a different key exchange.
- **Fix:** Enable PQ in the QUIC stack too.

### EP-003 · info · Default certificate without SNI

- **Detect:** A handshake without SNI returns a different certificate or fails.
- **Why it matters:** Old clients and scanners see a different identity.
- **Fix:** Check the default virtual host's certificate.

### EP-004 · medium · STARTTLS service without PQ

- **Detect:** SMTP, IMAP, POP3, LDAP, FTP, XMPP or Postgres after STARTTLS: same checks as KX and ID.
- **Why it matters:** Mail and directory traffic is a long-lived harvest target.
- **Fix:** Same as KX-001, on the mail or directory server's TLS stack.

### EP-005 · low · Classical token signing keys (JWKS)

- **Detect:** OIDC discovery or JWKS lists RS256, ES256 or EdDSA keys.
- **Why it matters:** Token signatures could be forged by a future quantum computer. Rotation reaches every relying party.
- **Fix:** Inventory relying parties, keep key rotation automated, track JOSE ML-DSA standardisation.

### EP-006 · low · Classical DNSSEC algorithms

- **Detect:** DNSKEY records use RSA or ECDSA (algorithm 8, 13 and so on).
- **Why it matters:** DNSSEC has no standard PQ algorithm yet. Responses are size-limited, which makes PQ hard.
- **Fix:** Plan only. Follow IETF DNSOP work.

### EP-007 · high · Weak or unsafe token signing setup

- **Detect:** A JWKS publishes a symmetric (oct) key or an RSA key under 2048 bits, or OIDC discovery advertises the `none` algorithm.
- **Why it matters:** Classical problems now: a published symmetric key lets anyone mint tokens; `none` means unsigned tokens.
- **Fix:** Remove symmetric keys from the JWKS, rotate RSA keys to 2048+ (or ES256), and drop `none`.

### EP-008 · medium · Deprecated DNSSEC algorithm

- **Detect:** A DNSKEY or DS uses RSAMD5, DSA, RSASHA1, RSASHA1-NSEC3-SHA1 or ECC-GOST.
- **Why it matters:** Validators are dropping these; a zone signed only with them is treated as unsigned.
- **Fix:** Roll the zone to ECDSAP256SHA256 (13) or ED25519 (15).

### EP-009 · info · DNSSEC not in effect

- **Detect:** The zone has no DNSKEY, or has DNSKEYs but no DS record in the parent zone.
- **Why it matters:** Without a DS in the parent, resolvers never validate the signatures, so the keys protect nothing. Not a quantum issue, but worth knowing.
- **Fix:** If you want DNSSEC: enable signing at your DNS provider and add the DS record it shows at your registrar.

### EP-010 · pass · Post-quantum token signing keys

- **Detect:** Every key in the JWKS is ML-DSA or SLH-DSA.
- **Why it matters:** Tokens resist quantum forgery.
- **Fix:** Check that every relying party can verify these algorithms.

## Phase 3

### SSH-001 · high · No post-quantum SSH key exchange

- **Detect:** The server's KEXINIT lists neither mlkem768x25519-sha256 nor sntrup761x25519-sha512 (or the local ssh client is older than OpenSSH 9.0).
- **Why it matters:** SSH sessions (including the data they carry) can be recorded and decrypted later.
- **Fix:** Upgrade to OpenSSH 9.0+ (sntrup761x25519) or 9.9+ (mlkem768x25519, the default from 10.0).

### SSH-008 · pass · Post-quantum SSH key exchange available

- **Detect:** The server offers (or the local client prefers) mlkem768x25519-sha256 or sntrup761x25519-sha512.
- **Why it matters:** Clients that support it (OpenSSH 9.0+) get a post-quantum key exchange.
- **Fix:** Nothing to do. Keep OpenSSH current: 10.0 made mlkem768x25519 the default.

### SSH-009 · medium · Terrapin attack not mitigated

- **Detect:** chacha20-poly1305, or a CBC cipher with an -etm MAC, is offered without the strict key exchange marker (kex-strict-s-v00).
- **Why it matters:** CVE-2023-48795 lets an attacker on the path drop messages at the start of the session.
- **Fix:** Upgrade to OpenSSH 9.6+ (or a patched SSH library), which negotiates strict key exchange.

### SSH-010 · medium · SSH private key without a passphrase

- **Detect:** A private key file in the scanned directory is not encrypted.
- **Why it matters:** Whoever copies the file can use the key. A classical risk now, whatever the algorithm.
- **Fix:** Add a passphrase (`ssh-keygen -p -f KEY`), use an agent, or move to a hardware-backed key (sk- types).

### SSH-002 · high · Weak SSH key exchange

- **Detect:** diffie-hellman-group1-sha1, group14-sha1 or group-exchange-sha1 offered.
- **Why it matters:** Classically weak.
- **Fix:** Remove them from KexAlgorithms.

### SSH-003 · low · Classical SSH host keys

- **Detect:** Host keys are RSA, ECDSA or Ed25519 (no PQ host key standard is widely deployed).
- **Why it matters:** A future quantum computer could impersonate the server.
- **Fix:** Plan only. Prefer Ed25519 now, and track PQ host key support in OpenSSH.

### SSH-004 · high · Weak SSH host key or signature

- **Detect:** ssh-dss host key, or ssh-rsa (SHA-1) as the only RSA signature.
- **Why it matters:** Classically weak.
- **Fix:** Use Ed25519, or rsa-sha2-256/512.

### SSH-005 · medium · Weak SSH ciphers or MACs

- **Detect:** CBC, 3DES, arcfour, hmac-sha1, hmac-md5 or umac-64 offered.
- **Why it matters:** Classically weak.
- **Fix:** Remove them from Ciphers and MACs.

### SSH-006 · medium · Client or server config disables PQ

- **Detect:** `KexAlgorithms` in ssh_config or sshd_config (or the client's effective setting from `ssh -G`) leaves out the hybrid algorithms.
- **Why it matters:** An explicit list made before PQ existed silently turns it off.
- **Fix:** Add mlkem768x25519-sha256 and sntrup761x25519-sha512 first, or remove the override.

### SSH-007 · low · Old-style user keys

- **Detect:** User keys are RSA under 3072 bits or DSA.
- **Why it matters:** Weak classically, and still quantum-vulnerable at any size.
- **Fix:** Rotate to Ed25519, and plan for PQ keys once OpenSSH supports them.

## Phase 4

### ER-005 · info · Some items could not be read

- **Detect:** Folders or files without read permission, keystores whose password isn't known, formats not decoded (BKS), or no trust stores found.
- **Why it matters:** Whatever is inside wasn't inventoried, so the result is incomplete.
- **Fix:** Run as the owner (or with sudo), or set PQSCAN_KEYSTORE_PASS for keystores.

### INV-001 · low · Classical certificates and keys on disk

- **Detect:** PEM, DER, PKCS#1, PKCS#8 and OpenSSH key files under the given paths: key type, size, signature, expiry, owner path.
- **Why it matters:** The inventory every migration plan starts from.
- **Fix:** Record owner and lifetime. Prioritise long-lived and widely trusted keys.

### INV-002 · medium · Private CA with a classical root

- **Detect:** A CA certificate (basicConstraints CA:TRUE) with an RSA or ECDSA key and a long lifetime.
- **Why it matters:** Every system that trusts it has to change. Starting late is the main risk.
- **Fix:** Plan a PQ or composite hierarchy and pilot ML-DSA issuance. Private PKI can move before the public web.

### INV-003 · low · Classical entries in Java and other keystores

- **Detect:** JKS, JCEKS, PKCS#12 (.p12/.pfx) and BKS: every key and certificate entry, read with a password from `--keystore-pass` or an environment variable.
- **Why it matters:** Application keys and trusted certificates often live only in keystores, where file scans can't see them.
- **Fix:** Inventory entries per application. JDK 24+ can generate and use ML-DSA and ML-KEM keys for a pilot.

### INV-004 · medium · Legacy keystore format

- **Detect:** JKS or JCEKS format, or PKCS#12 using RC2/3DES/SHA-1 encryption.
- **Why it matters:** Weak classical protection of the private keys inside.
- **Fix:** Convert to PKCS#12 with AES-256 and PBKDF2 (`keytool -importkeystore -deststoretype pkcs12`).

### INV-005 · info · Trust store roots by algorithm

- **Detect:** OS and runtime trust stores (Linux ca-certificates, Java cacerts, NSS/Firefox, Windows and macOS stores, container CA bundles): roots by key type and expiry.
- **Why it matters:** Every trust store has to accept PQ roots before PQ server certificates can be used. Some are frozen in images and devices.
- **Fix:** Know which stores you control and how they're updated. Rebuild images regularly.

### INV-006 · medium · Unencrypted private keys

- **Detect:** Private key files with no passphrase, or readable by other users.
- **Why it matters:** Classical risk now: whoever copies the file has the key.
- **Fix:** Move keys to a secrets manager, KMS or HSM, or at least encrypt and restrict them.

### INV-007 · low · Kubernetes TLS secrets and issuers

- **Detect:** kubernetes.io/tls secrets, cert-manager Issuers and Certificates, and service mesh CAs (Istio, Linkerd): algorithms and expiry.
- **Why it matters:** Cluster-internal TLS doesn't show up in external scans.
- **Fix:** Same as INV-001. Check that issuers and the mesh CA can move to ML-DSA.

### INV-008 · low · Container images

- **Detect:** Certificates, keys, CA bundles and the bundled OpenSSL version inside image layers.
- **Why it matters:** Images freeze old crypto libraries and trust stores long after the host is updated.
- **Fix:** Rebuild on current base images. Add image scanning to CI.

### INV-009 · low · PGP/GPG keys

- **Detect:** Public and secret keyrings: RSA, DSA, ECC keys and expiry.
- **Why it matters:** Signed and encrypted mail and files are long-lived harvest targets.
- **Fix:** Inventory. Track OpenPGP PQC (ML-KEM and ML-DSA) support in GnuPG and Sequoia.

### INV-010 · pass · Post-quantum keys or certificates found

- **Detect:** ML-DSA, SLH-DSA or ML-KEM keys and certificates, PQ or composite PGP keys, or an OpenSSL 3.5+ library in an image.
- **Why it matters:** These are already quantum-safe.
- **Fix:** Nothing to do. Keep them; check that everything that must read them can.

### INV-011 · medium · Keystore with a default password

- **Detect:** A keystore holding private keys opens with an empty password or a well-known one (changeit, changeme, password).
- **Why it matters:** Anyone who copies the file can use its keys. A classical risk now, whatever the algorithms.
- **Fix:** Set a strong password (`keytool -storepasswd`, or re-export the PKCS#12), and keep it in a secrets manager.

### INV-012 · low · Expired certificates still on disk

- **Detect:** Certificates past their expiry, outside trust stores.
- **Why it matters:** Clutter that hides what is in use, and a sign the owner may be gone.
- **Fix:** Delete them, or find out what still loads them.

### INV-013 · low · Out-of-date trust store

- **Detect:** A trust store copy still holds roots that have expired: a sign it isn't updated with the system store.
- **Why it matters:** An expired root can't validate new certificates, so it isn't a risk by itself. But a stale copy also misses newer roots and later distrust decisions, and it will miss post-quantum roots when they arrive.
- **Fix:** Update whatever ships that copy (the OS package, pip install -U certifi, the JDK), or point the program at the system store.

## Phase 5

### CODE-001 · low · Classical public-key crypto in code

- **Detect:** Use of RSA, ECDSA, ECDH, DH and DSA APIs in Java, Python, Go, JavaScript/TypeScript, C#, C/C++, Rust and PHP (e.g. KeyPairGenerator.getInstance("RSA"), crypto/ecdsa, generateKeyPair('rsa'), RSA.Create()).
- **Why it matters:** Each call site has to change. Hard-coded algorithms block crypto-agility.
- **Fix:** Route crypto through one configurable layer, then switch algorithms there.

### CODE-002 · medium · Code that pins TLS groups or disables PQ

- **Detect:** Explicit group or curve lists without a PQ group: Go tls.Config CurvePreferences, Java jdk.tls.namedGroups, Node ecdhCurve, Python set_ecdh_curve, OpenSSL SSL_CTX_set1_groups.
- **Why it matters:** A list written before PQ existed turns it off even after the library supports it.
- **Fix:** Remove the override (library defaults now include X25519MLKEM768), or put the hybrid group first.

### CODE-003 · high · Broken or weak crypto in code

- **Detect:** MD5 or SHA-1 for signatures or passwords, DES, 3DES, RC4, ECB mode, RSA PKCS#1 v1.5 encryption, RSA keys under 2048 bits, static IVs.
- **Why it matters:** Classically weak now.
- **Fix:** Replace with AES-GCM, SHA-256+, RSA-OAEP or (better) hybrid KEM-based encryption, and proper password hashing.

### CODE-004 · high · Private keys committed to source

- **Detect:** PEM, PKCS#8 or OpenSSH private keys, keystores, or JWK private keys in the repository or its history.
- **Why it matters:** Anyone with repo access has the key.
- **Fix:** Revoke and rotate the key, remove it from history, and keep keys in a secrets manager.

### CODE-005 · pass · Post-quantum crypto in code or dependencies

- **Detect:** ML-KEM, ML-DSA or SLH-DSA APIs, X25519MLKEM768, or a PQ library (liboqs, @noble/post-quantum, CIRCL, Go crypto/mlkem), or a runtime whose TLS uses ML-KEM by default (OpenSSL 3.5+, Go 1.24+).
- **Why it matters:** Already quantum-safe, or ready to be.
- **Fix:** Nothing to do. Check that every peer it talks to can follow.

### CODE-006 · info · MD5 or SHA-1 hashing

- **Detect:** MD5 or SHA-1 digests whose purpose can't be told from the code.
- **Why it matters:** Fine for checksums and cache keys; broken for signatures, certificates and passwords.
- **Fix:** Check what each one is for. Use SHA-256+ for anything security-relevant, and a password hash (Argon2, scrypt, bcrypt) for passwords.

### DEP-001 · medium · Crypto library without PQ support

- **Detect:** Lockfiles, SBOMs and package lists: OpenSSL < 3.5, Go < 1.24, JDK < 24, and other libraries older than their FIPS 203/204 release (version table in code.py; Dockerfile base images map to the OpenSSL their distribution ships).
- **Why it matters:** PQ can't be turned on until the library supports it.
- **Fix:** Upgrade. Where you can't, terminate TLS in front of the service with a PQ-capable proxy.

### DEP-002 · info · Crypto library with PQ support but old defaults

- **Detect:** The library supports ML-KEM, but the version in use doesn't enable it by default.
- **Why it matters:** PQ is available but needs explicit configuration.
- **Fix:** Enable it in config, or upgrade to a version where it's the default.

### CFG-001 · medium · Web server or proxy config without PQ

- **Detect:** nginx ssl_ecdh_curve, Apache SSLOpenSSLConfCmd Groups, HAProxy curves, Envoy ecdh_curves, Traefik curvePreferences, Caddy curves: lists that leave out X25519MLKEM768.
- **Why it matters:** Same as CODE-002, in config. Often copied from old hardening guides.
- **Fix:** Add X25519MLKEM768 first, or remove the list to take the library default.

### CFG-002 · high · Config enables legacy TLS or weak ciphers

- **Detect:** ssl_protocols/SSLProtocol/MinProtocol allowing TLS 1.0 or 1.1, cipher lists with kRSA, 3DES, RC4 or NULL.
- **Why it matters:** Classically weak now (PR-003/004/006 seen in config, before deployment).
- **Fix:** Fix the config: TLS 1.2+ with ECDHE only, TLS 1.3 preferred.

### CFG-003 · medium · Runtime crypto policy without PQ

- **Detect:** openssl.cnf Groups/MinProtocol, Java java.security (jdk.tls.namedGroups, disabledAlgorithms), and system crypto policies (RHEL update-crypto-policies).
- **Why it matters:** System-wide settings override what applications would otherwise do.
- **Fix:** Add PQ groups to the policy. On RHEL, use a policy that enables ML-KEM.

### CFG-004 · medium · Infrastructure as code with non-PQ TLS policies

- **Detect:** Terraform, CloudFormation, Bicep and Helm: load balancer, API gateway and CDN TLS policy names and minimum versions.
- **Why it matters:** Cloud load balancers only negotiate PQ when their TLS policy allows it.
- **Fix:** Select the provider's TLS 1.3 policy that includes ML-KEM, where one exists.

### CFG-005 · medium · VPN without post-quantum key exchange

- **Detect:** IPsec/IKEv2 configs (strongSwan, Libreswan) without an ML-KEM additional key exchange (RFC 9370). WireGuard without a preshared key. OpenVPN TLS settings.
- **Why it matters:** VPN tunnels carry bulk internal traffic, a prime harvest target.
- **Fix:** IKEv2: add an ML-KEM additional key exchange. WireGuard: add per-peer preshared keys, distributed securely, as an interim measure.

## Phase 6

### CLD-001 · low · Classical keys in cloud KMS or HSM

- **Detect:** AWS KMS, Azure Key Vault, Google Cloud KMS and PKCS#11 HSMs: asymmetric key specs (RSA, ECC), usage, rotation.
- **Why it matters:** Signing and key-wrapping keys often live for years.
- **Fix:** Inventory. Where the provider or HSM offers ML-DSA or ML-KEM keys, pilot them for new keys.

### CLD-002 · low · Cloud-managed certificates

- **Detect:** AWS ACM, Azure Key Vault certificates, Google Certificate Manager: key algorithm, expiry, where attached.
- **Why it matters:** Managed certificates are easy to forget in an inventory.
- **Fix:** Include them in the inventory. They switch to PQ when the provider does.

### CLD-003 · medium · Live load balancer or CDN TLS policy without PQ

- **Detect:** Through the provider API: the TLS policy attached to each listener, gateway or distribution.
- **Why it matters:** Catches drift from what the infrastructure code says (CFG-004).
- **Fix:** Switch to a PQ-capable TLS policy.

### CLD-004 · low · Keys in secrets managers

- **Detect:** Vault, AWS Secrets Manager, Azure Key Vault secrets and GCP Secret Manager holding PEM, JWK or keystore material.
- **Why it matters:** Keys stored as secrets are invisible to KMS inventories.
- **Fix:** Inventory. Move signing keys into KMS or HSM where possible.

### SIG-001 · medium · Classical firmware and software signing keys

- **Detect:** Code signing certificates and keys: Authenticode, Apple, JAR, Android APK, RPM/DEB repository keys, cosign/Sigstore, container image signing.
- **Why it matters:** Signatures are verified for the life of the device or package. CNSA 2.0 puts software and firmware signing first.
- **Fix:** Plan PQ signing (ML-DSA, or LMS/XMSS for firmware) and dual-sign during the transition.

### SIG-002 · low · Classical document and email signing

- **Detect:** S/MIME certificates, PDF signing certificates and document timestamping.
- **Why it matters:** Signed documents must stay verifiable for years.
- **Fix:** Inventory. Plan long-term validation (re-timestamping) and PQ certificates when the CAs offer them.

### SIG-003 · low · Classical SAML signing certificates

- **Detect:** SAML IdP and SP metadata: signing and encryption certificates.
- **Why it matters:** Federation trust is configured by hand at every partner, so it's slow to rotate.
- **Fix:** Inventory partners. Automate metadata refresh so a rollover is cheap.

### SIG-004 · pass · Post-quantum signing in place

- **Detect:** Artifacts, certificates or keys that sign with ML-DSA, SLH-DSA or a composite.
- **Why it matters:** These signatures stay trustworthy after a quantum computer arrives.
- **Fix:** Nothing to do. Make sure every verifier can check them.

### CLD-006 · info · Cloud services not checked

- **Detect:** Services that are switched off (API not enabled, billing off, region not opted in) in the project or account.
- **Why it matters:** Nothing can be stored in a service that is off, so there is nothing to inventory there.
- **Fix:** Nothing to do. If you expected keys there, check you scanned the right project, subscription or region.

### CLD-005 · pass · Post-quantum keys or TLS policies in the cloud

- **Detect:** KMS or HSM keys with ML-DSA or ML-KEM specs, or load balancer TLS policies that include ML-KEM.
- **Why it matters:** Already quantum-safe.
- **Fix:** Nothing to do. Use them as the template for new keys and listeners.

