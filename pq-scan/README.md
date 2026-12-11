# pq-scan

Finds where your systems still rely on cryptography that a large quantum computer could
break, and says what to change. It checks live TLS endpoints, SSH, files and keystores,
source code, dependencies and config, cloud key management and signing. For TLS it looks at
the two halves of a handshake separately:

- **Key exchange.** Is the session key agreed with a post-quantum hybrid such as
  X25519MLKEM768? If not, recorded traffic can be decrypted later ("harvest now, decrypt
  later"). This is the urgent part.
- **Identity.** Are the certificate keys and signatures (leaf, chain, handshake signature,
  root) still RSA or ECDSA? These can't be forged until a quantum computer exists, but
  certificates and trust stores take years to change, so they need planning now.

It also reports the classical problems it sees along the way (old TLS versions, no forward
secrecy, weak keys, SHA-1, expiry), because they matter sooner.

It needs Python 3.8+ (standard library only) and OpenSSL 3.5+. If your OpenSSL is older, it
runs itself inside Docker (`alpine:3.22`, which ships OpenSSL 3.5).

> **Status: 0.7.3, all seven phases work**: websites; mail and other TLS servers, CDN origins,
> HTTP/3, token signing keys, DNSSEC; SSH servers and local SSH keys; certificate and key files,
> keystores, trust stores, PGP keys, Kubernetes and container images; source code, dependencies
> and configs; cloud KMS, certificates and TLS policies, HSMs, and signing. It runs from a config
> file or in GitHub Actions, compares with the last run, and exports a CycloneDX CBOM and SARIF.

Only scan systems you own or are allowed to test.

## Quick start

```
git clone https://github.com/techforum-repo/security-toolkit
cd security-toolkit/pq-scan
./start.sh
```

That opens the web UI in your browser. `start.sh` checks for Python 3.8+, says what will scan
websites (a local OpenSSL 3.5+, or Docker) and how to install one if neither is there, and over
SSH prints the port-forward command instead of opening a browser. Everything else is the
command line below.

Other ways to get it ([releases](https://github.com/techforum-repo/security-toolkit/releases)):

```bash
# Docker image, nothing else to install
docker run --rm ghcr.io/techforum-repo/pq-scan www.example.com
docker run --rm -v "$PWD":/src:ro ghcr.io/techforum-repo/pq-scan code:/src

# pip, adds a pq-scan command
pip install "git+https://github.com/techforum-repo/security-toolkit@pq-scan-v0.7.3#subdirectory=pq-scan"
pq-scan www.example.com
```

### Linux, macOS and other Unix

| | Linux | macOS | FreeBSD and other Unix |
|---|---|---|---|
| Python 3.8+ | distribution package | `brew install python`, or the Xcode one | package |
| Website (TLS) scans | OpenSSL 3.5+ (Ubuntu 25.10+, Debian 13+, Fedora 42+), else Docker | `brew install openssl@3` (found automatically, though it isn't on PATH), else Docker Desktop | OpenSSL 3.5+ (FreeBSD 15 has it in base) |
| SSH, DNSSEC, token checks | yes | yes | yes |
| `localhost` targets through Docker | yes | no: in Docker Desktop, localhost is the container. Use Homebrew's OpenSSL. | n/a |

Tested on Linux (Ubuntu, Alpine). macOS is covered by tests that simulate it (LibreSSL on PATH,
Homebrew OpenSSL off it, Docker Desktop networking), not yet on a real Mac. Windows: use WSL.

## Usage

```
python3 pq_scan.py www.example.com
python3 pq_scan.py https://www.example.com/ api.example.com:8443 [2001:db8::1]:443
python3 pq_scan.py -f hosts.txt --format markdown -o report.md
python3 pq_scan.py -f hosts.txt --format json --fail-on high     # CI: exit 1 on high findings
python3 pq_scan.py --profile cnsa2 vpn.example.com               # adds CNSA 2.0 rules
python3 pq_scan.py www.example.com www.example.com@203.0.113.10  # CDN edge vs the origin behind it
python3 pq_scan.py smtp://mail.example.com imaps://mail.example.com ldap://dir.example.com
python3 pq_scan.py oidc:https://login.example.com                # token signing keys via OIDC discovery
python3 pq_scan.py jwks:https://api.example.com/jwks.json        # or a JWKS directly
python3 pq_scan.py www.example.com --dnssec                      # plus DNSSEC for the host's zone
python3 pq_scan.py ssh://git.example.com ssh://bastion.example.com:2222   # SSH servers (no login)
python3 pq_scan.py ssh-local:                                    # this machine's SSH keys and configs
python3 pq_scan.py files:~/projects/my-app files:/etc/ssl         # certificates, keys, keystores in folders
python3 pq_scan.py truststores: gpg:                             # this machine's trust stores and GnuPG keyring
python3 pq_scan.py k8s: image:nginx:1.27                         # a cluster (kubectl) and a container image (docker)
python3 pq_scan.py code:~/projects/my-app                        # source, dependencies, configs, git history
python3 pq_scan.py gcp:my-project aws:eu-west-1 azure:           # cloud, through your existing CLI login
python3 pq_scan.py signing:~/releases saml:https://idp.example.com/metadata
python3 pq_scan.py internal.example.com --cafile corp-root.pem   # private CA
python3 pq_scan.py --check-openssl                               # which OpenSSL will be used
python3 pq_scan.py --list-rules                                  # every case, with severity and fix
```

Example (`www.albinsblog.com`, December 2026):

```
www.albinsblog.com:443
  Key exchange: hybrid (X25519MLKEM768)
  Identity:     classical (ECDSA P-256 leaf, root ECDSA P-384)
  Worst:        low

  LOW    ID-001   Classical leaf certificate key
                leaf albinsblog.com: ECDSA P-256
                Fix: Public CAs don't yet issue ML-DSA web certificates widely, so plan rather
                     than act: automate issuance (ACME), keep lifetimes short, ...
  ...
  PASS   KX-007   Post-quantum key exchange in use
                negotiated X25519MLKEM768. PQ groups accepted alone: X25519MLKEM768
```

How to read that, and every other kind of result: [Reading the output](#reading-the-output).

| Option | Meaning |
|---|---|
| `--format text\|json\|markdown\|cbom\|sarif`, `-o FILE` | Report format and destination. JSON with `--include-raw` adds the scan data (probes, hits, keys). See [Output formats](#output-formats). |
| `-c FILE` | A scan config: options and targets in one file. See [A scan config](#a-scan-config). |
| `--fail-on high\|medium\|low\|never` | Exit 1 if any finding is at least this severe. Default `never`. |
| `--baseline JSON`, `--fail-on-new SEVERITY` | Report what changed since an earlier result; exit 1 only on new findings at least this severe. |
| `--profile cnsa2` | Adds CN-001 to CN-003 (ML-KEM-1024, ML-DSA-87, AES-256). |
| `--cafile PEM` | Extra trusted roots, for private CAs. Also used to find the trust anchor. |
| `--servername NAME` | SNI to send when scanning by IP (or use `name@address`). |
| `PQSCAN_KEYSTORE_PASS` (environment) | Password for PKCS#12 keystores. Never a command-line option, so it stays out of shell history and process lists. Without it, an empty password and the usual defaults are tried; JKS/JCEKS need none to inventory. |
| `--dnssec`, `--resolver IP[:PORT]` | Also check DNSSEC for every host's zone; which resolver to ask (default: this machine's, looking past a systemd-resolved stub to its upstream). |
| `--save-raw DIR` | Keep every probe's raw `s_client` output (for bug reports). |
| `--expiry-days N`, `--timeout S`, `-j N` | Expiry warning window (30), seconds per handshake (15), targets in parallel (4). |
| `--openssl PATH`, `--no-docker` | Use a specific OpenSSL; never fall back to Docker. |

Exit codes: 0 done, 1 `--fail-on` threshold reached, 2 no target could be scanned.

Target forms:

| Form | Scans |
|---|---|
| `host`, `host:port`, `[IPv6]:port`, `https://host/…` | TLS |
| `smtp://`, `submission://`, `imap://`, `pop3://`, `ldap://`, `ftp://`, `xmpp://`, `postgres://`, `mysql://` | TLS after STARTTLS, default port per protocol |
| `smtps://`, `imaps://`, `pop3s://`, `ldaps://` | TLS from the start on the protocol's TLS port |
| `name@address[:port]` | TLS to that address while presenting `name`: the origin behind a CDN. Scan `name` too and the two are compared (EP-001). |
| `oidc:https://issuer` | OpenID Connect discovery, then its JWKS |
| `jwks:https://…` | A JWKS document |
| `dns:name` | DNSSEC keys of the zone containing `name` |
| `ssh://host[:port]` | An SSH server's key exchange, host keys, ciphers and MACs. Read from its first message, before any login; host key sizes come from `ssh-keyscan` if installed. |
| `files:PATH` | Every certificate, key, CSR, keystore (PKCS#12, JKS, JCEKS) and PGP key under a folder, or one file. PEM, DER, PKCS#1/#8, SEC1, OpenSSH, PKCS#7, and Kubernetes Secret and cert-manager YAML. |
| `truststores:` | OS bundle, macOS keychains, Java `cacerts`, Python `certifi`, Firefox/NSS databases |
| `gpg:` or `gpg:HOMEDIR` | GnuPG keyring: your keys, and other people's public keys, separately |
| `k8s:` or `k8s:CONTEXT` | `kubernetes.io/tls` secrets, Istio and Linkerd CA secrets, cert-manager Certificates (needs `kubectl` and read access) |
| `image:REF` | A container image's certificates, keys and CA bundle, and its OpenSSL version (needs `docker`; pulls the image if needed) |
| `code:PATH` | A repository: crypto calls in Java/Kotlin, Python, Go, JS/TS, C#, C/C++, Rust and PHP; private keys and keystores in the tree and in git history; runtime versions from Dockerfiles, `go.mod`, Java and .NET build files and SBOMs; nginx, Apache, HAProxy, Envoy, Traefik, Caddy, ingress-nginx, `openssl.cnf`, `java.security`, crypto-policies, Terraform/CloudFormation/Bicep TLS policies, strongSwan/Libreswan, WireGuard and OpenVPN configs. Skips `node_modules`, `vendor`, `build` and similar. A line containing `pq-scan: ignore` is skipped; a `.pqscanignore` file lists paths to skip. |
| `aws:`, `aws:REGION[,REGION]`, `aws:all` | AWS KMS asymmetric keys, ACM certificates, load balancer listener TLS policies, CloudFront minimum TLS, Secrets Manager entries whose name or tags suggest key material. Uses the `aws` CLI and its current login; the default region unless given. |
| `azure:` or `azure:SUBSCRIPTION` | Key Vault keys (RSA size, EC curve, HSM-backed), certificates, secrets by content type; Application Gateway TLS policies. Uses `az` and its login. |
| `gcp:` or `gcp:PROJECT` | Cloud KMS asymmetric keys in every location, Compute SSL certificates, Certificate Manager, SSL policies, Secret Manager entries by name. Uses `gcloud` and its login. |
| `pkcs11:/path/module.so` | Public keys and certificates on every initialised HSM or smart card token, listed without logging in (`pkcs11-tool` from OpenSC). |
| `signing:PATH` | Signed artifacts and signing material: JAR/WAR/APK/AAB (v1 and v2/v3), Windows PE and EFI (Authenticode), PDF signatures, S/MIME mail, detached `.p7s`, SAML metadata, Sigstore bundles, cosign keys, PGP keys, certificates whose EKU is code, email, document or timestamp signing. |
| `signing:` | This machine's package repository keys (apt, rpm, apk). |
| `saml:URL` | SAML metadata over HTTPS: signing and encryption certificates per entity. |
| `ssh-local:` or `ssh-local:/dir` | SSH keys, `authorized_keys` and configs in `~/.ssh` and `/etc/ssh` (or one directory), plus the ssh client's effective settings (`ssh -G`). Reads key types, sizes and whether a passphrase is set; never prints or stores key material. |

Each TLS target gets about 20 short handshakes, including HTTP/3 for HTTPS targets. That is
normal client traffic, but it may show up in the server's logs or a WAF. Token, DNSSEC and SSH
checks need no OpenSSL 3.5 or Docker. When Docker stands in for OpenSSL, only the TLS targets
run in it; everything else runs on your machine, so `ssh-local:` reads your keys, not the container's.

## Reading the output

Each target gets a block like the example above:

```
<target>
  <summary line 1>      what pq-scan found on the first axis (key exchange, runtime, keys…)
  <summary line 2>      the second axis (identity, crypto calls, host keys…)
  Worst:        <value> the most serious problem in this block
                        (blank line)
  <LEVEL>  <RULE-ID>  <title>
                <what was seen: the evidence, with file and line or host and value>
                Fix: <what to change>    (only on HIGH, MEDIUM and LOW)
  ...
N target(s): high 0, medium 0, low 4, info 2, pass 1
```

### Levels

| Level | Meaning | Example |
|---|---|---|
| **HIGH** | Fix soon. A weakness today, quantum or not. | Expired certificate, TLS 1.0 accepted, a private key committed to git |
| **MEDIUM** | Plan a fix. Post-quantum is practical here and not used, or a real hygiene problem. | No hybrid key exchange on a server; an SSH key without a passphrase |
| **LOW** | Track it. Classical, but nothing better is widely available yet. | ECDSA web certificate, classical code-signing key |
| **INFO** | A fact for the inventory. Nothing is wrong. | The roots in your trust stores; a cloud service that is switched off |
| **PASS** | Something already done right. | Post-quantum key exchange in use |

### The Worst line

| Value | Read it as |
|---|---|
| `high`, `medium`, `low` | The most serious problem in the block. Start with the findings at that level. |
| `pass (nothing to fix, something done right)` | No problems, and at least one PASS finding. |
| `none (nothing to fix, facts only)` | No problems and nothing to praise: only INFO findings, or nothing found (a repository with no crypto calls, an unsigned DNS zone, an empty cloud project). |
| `not scanned` | The target couldn't be reached or read. The finding below it says why. |

The last line counts findings by level across all targets, so `pass 0` there only means no PASS findings, not that something failed.

### The two summary lines, by kind

| Kind | Line 1 | Line 2 |
|---|---|---|
| Websites and other TLS servers | `Key exchange:` hybrid, classical or none | `Identity:` leaf and root key types |
| SSH servers | `Key exchange:` the negotiated algorithm | `Host keys:` |
| `ssh-local:` | `Key exchange:` what your client would use | `Keys:` your key files |
| `code:` | `Runtime:` the language or library versions found, and whether they can do post-quantum | `Crypto calls:` classical, post-quantum only, or none; "only in tests" when every hit is in test files |
| Cloud (`aws:`, `azure:`, `gcp:`) | `TLS policies:` load balancer and CDN policies | `Keys, certs:` KMS keys and certificates |
| `pkcs11:` | `Keys, certs:` token objects | |
| `files:`, `truststores:`, `gpg:`, `k8s:`, `image:` | `Found:` what was on disk, by algorithm | |
| `jwks:`, `oidc:` | `Signing keys:` | |
| `dns:` | `DNSSEC keys:` signed or unsigned, and the key algorithms | |
| `signing:`, `saml:` | `Signers:` or `Certificates:` | |

### Judgment calls worth knowing

- **Test files.** Code hits under `tests/`, `fixtures/`, `examples/` and similar are marked `(test)`. If every hit of a rule is in test files, the finding becomes INFO and starts with "only in test files". Test code isn't shipped. A committed private key stays HIGH wherever it is, because a leaked key is a leaked key.
- **Public trust store roots are INFO.** You can't replace them yourself, and no public post-quantum roots exist yet. A store copy that still holds expired roots is LOW (INV-013): it isn't kept up to date, so it will also miss post-quantum roots when they arrive.
- **Mail servers.** Many still accept TLS 1.0 and non-forward-secret RSA key exchange for old clients. pq-scan reports that as HIGH because it is weak; whether you can turn it off depends on who connects.
- **What pq-scan can't see.** It sees what it can reach. Behind a CDN, `name@origin` shows what the origin supports, not what the CDN chose on that hop. That needs the CDN's or the origin's logs.
- To silence one line of code on purpose, add a `pq-scan: ignore` comment to it. To skip whole paths, list them in a `.pqscanignore` file at the repository root.

Every rule, with its level, why it matters and how to fix it: `python3 pq_scan.py --list-rules`, or [docs/RULES.md](docs/RULES.md).

## Web UI

```
./start.sh                                # or: python3 pq_scan.py ui
./start.sh --port 9000                    # another port (default 8765)
./start.sh --no-browser                   # print the link instead of opening a browser
./start.sh --runs-dir ~/pq-scan-runs      # keep past runs somewhere else
```

Before it starts, `start.sh` checks for Python 3.8+ and says what will scan websites (local
OpenSSL 3.5+, or Docker). When you are logged in over SSH it prints the port-forward command to
run on your own computer, for example `ssh -L 8765:127.0.0.1:8765 user@server`.

**Categories.** The home page has one card per category. Each card lists the target forms it
accepts and the checks it runs:

| Category | Example targets |
|---|---|
| Websites (TLS) | `www.example.com`, `https://api.example.com:8443/` |
| Mail and other servers | `smtp://mail.example.com`, `imaps://mail.example.com`, `origin.example.com@203.0.113.10`, `jwks:https://login.example.com/.well-known/jwks.json` |
| SSH | `ssh://git.example.com`, `ssh-local:` |
| Files and keystores | `files:/etc/ssl`, `files:~/keystore.p12`, `truststores:`, `gpg:`, `k8s:`, `image:nginx:latest` |
| Code and config | `code:~/projects/my-app` |
| Cloud and signing | `aws:`, `azure:`, `gcp:my-project`, `pkcs11:/usr/lib/softhsm/libsofthsm2.so`, `signing:~/build`, `saml:https://idp.example.com/metadata` |

**Options** (under each category's target box):

- **Profile:** `default`, or `cnsa2`, which adds the CNSA 2.0 rules: ML-KEM-1024 key exchange,
  ML-DSA-87 signatures and AES-256.
- **SNI / server name:** send this name instead of the host, when you scan by IP address.
- **Private CA file (PEM):** trust your internal CA when checking chains.
- **Timeout per handshake (s)** and **Warn when expiring within (days)**.
- **DNSSEC:** also check the zone of every host, optionally through a given resolver.
- **Keystore password (PKCS#12):** for `.p12`/`.pfx` files. Java keystores need none.

**Results.** Progress shows live. Each target gets a verdict (key exchange and identity), the
findings with why each matters and how to fix it, and the evidence: handshakes and certificate
chains, SSH algorithm lists, keys, file and line hits in code, cloud resources and signers.

**Past runs** are kept in `pq-scan/reports/runs/` (git-ignored). Open any run again, download it
as Markdown, JSON, text or CBOM, **Scan again** with the same targets and options, or delete it.

The UI runs the same command-line scanner in the background, so results match the CLI and the
Docker fallback works the same way. It listens on 127.0.0.1 only, checks the Host header and
needs a per-session token for anything that starts, reads or deletes a scan, so other websites
open in your browser, and other users on the same machine, can't use it. The token is only in the
link the UI prints and opens (`http://127.0.0.1:8765/#token=…`), never in the page the server
sends, so open the UI with that link; the tab keeps it for reloads. Saved runs are kept in
`reports/runs/`, readable only by you. Standard library only.

Command line only: `--fail-on` and `--fail-on-new` (exit codes for CI), `-c` config files,
`--baseline`, `-f FILE` (in the UI, paste the list), `--format sarif`, `--save-raw` and
`--from-json` (in the UI, download a past run in another format instead).

## Testing

### Try it on something safe

Only scan systems you own or are allowed to test. To see every kind of result without touching
anything of yours:

```bash
python3 pq_scan.py www.albinsblog.com           # hybrid post-quantum key exchange, classical certificate
python3 pq_scan.py ssh://github.com             # public SSH server
python3 pq_scan.py all                          # this machine: SSH keys and config, trust stores, GPG, signing keys
python3 pq_scan.py code:.                       # pq-scan's own source code
```

`./tests/lab/run-lab.sh` (below) also starts deliberately weak local servers, and you can point
the UI at them while it runs.

### Test pq-scan itself

From `pq-scan/`:

| Command | What it runs | Needs |
|---|---|---|
| `python3 -m unittest discover -s tests -t .` | About 100 unit tests on saved handshakes, fixture files and fake cloud CLIs. Takes about 20 seconds. | Python 3.8+; openssl and git for some tests (skipped if missing) |
| `./tests/lab/run-lab.sh` | The lab: about 60 scenarios against real local servers in an Alpine container: TLS (good, legacy, weak, expired, mTLS), STARTTLS, SSH, keystores, PGP, an HSM token through SoftHSM, signing | Docker |
| `./tests/check-before-push.sh` | Everything: unit tests, lab, a real scan, exit codes, Python 3.8, a fresh copy of only the files git would push, CBOM and SARIF schema checks, and no keys or junk committed | Docker and internet |

The same tests run on GitHub for every push, on Linux and macOS, through
[.github/workflows/pq-scan-test.yml](../.github/workflows/pq-scan-test.yml).

## What it checks

Every case is a rule with an ID, severity, how it's detected, why it matters and how to fix
it. The full text is in [docs/RULES.md](docs/RULES.md), generated from `pqscan/rules.py`
(`python3 pq_scan.py --list-rules > docs/RULES.md`).

| Area | Rules | Phase |
|---|---|---|
| TLS key exchange: no PQ, PQ not chosen, X25519MLKEM768 missing, handshake breaks with PQ offered, extra round trip, pure ML-KEM, PQ in use, PQ-only with an uncommon group | KX-001 to KX-008 | 1 |
| Protocols and ciphers: no TLS 1.3, TLS 1.2, TLS 1.0/1.1, RSA key transport, weak DHE, broken ciphers, AES-128, only weakened clients connect | PR-001 to PR-008 | 1 |
| Identity: classical leaf, handshake signature, chain, root; mixed PQ/classical chain; PQ certificate; chain size | ID-001 to ID-007 | 1 |
| Classical hygiene: RSA < 2048, SHA-1/MD5, expired, expiring, verification failed, validity over 398 days | HY-001 to HY-006 | 1 |
| CNSA 2.0 profile: ML-KEM-1024, ML-DSA-87, AES-256 | CN-001 to CN-003 | 1 |
| Scan errors: DNS, connection, not TLS | ER-001 to ER-003 | 1 |
| More endpoints: dual certificates, client certificates (mTLS), CDN edge vs origin, HTTP/3, no-SNI default, STARTTLS, token signing keys, DNSSEC, weak token setups, deprecated or missing DNSSEC | ID-008, ID-009, EP-001 to EP-010, ER-004 | 2 |
| SSH: PQ key exchange, weak KEX, host keys, ciphers/MACs, configs that disable PQ, user keys | SSH-001 to SSH-007 | 3 |
| Files and stores: certificate and key files, private CAs, Java and PKCS#12 keystores, legacy keystore formats, OS and runtime trust stores, unencrypted keys, Kubernetes secrets and mesh CAs, container images, PGP keys | INV-001 to INV-009 | 4 |
| Code: classical public-key APIs (Java, Python, Go, JS/TS, C#, C/C++, Rust, PHP), code that pins TLS groups, broken crypto, committed private keys | CODE-001 to CODE-004 | 5 |
| Dependencies: crypto libraries without PQ, or with PQ off by default | DEP-001, DEP-002 | 5 |
| Config: web server and proxy groups, legacy TLS in config, OpenSSL/Java/system crypto policies, infrastructure as code TLS policies, VPN (IKEv2, WireGuard, OpenVPN) | CFG-001 to CFG-005 | 5 |
| Cloud and keys: KMS and HSM keys, managed certificates, live load balancer TLS policies, secrets managers | CLD-001 to CLD-004 | 6 |
| Signing: firmware and software signing, document and email signing, SAML | SIG-001 to SIG-003 | 6 |

## Adding a rule

Every case pq-scan reports is a rule in `pqscan/rules.py`, the single source of truth. There are
two kinds of change.

**1. A new pattern for an existing rule.** This is the most common change, for example another
library call that generates RSA keys, or another config syntax that pins TLS groups. Add one line
to the `SRC` table (source code) or the `CFG` table (config files) in `pqscan/code.py`:

```python
#  rule        languages   regex                                   what the report shows
("CODE-001", {"php"},    r'openssl_pkey_new\(',                   "OpenSSL key generation"),
```

`{1}` in the last field inserts the regex's first group, so `"{1} key generation"` can say which
algorithm. Use `{"*"}` for every language.

**2. A new rule.** Four steps:

1. Add it to `RULES` in `pqscan/rules.py`, next to its neighbours:
   ```python
   R("INV-014", 4, "low", "inventory", "Short title",
     "How it's detected.",
     "Why it matters.",
     "How to fix it."),
   ```
   The ID prefix says the area (KX key exchange, ID identity, PR protocol, EP endpoints, SSH, INV
   files, CODE/CFG/DEP code, CLD cloud, SIG signing, CN CNSA 2.0, ER errors). The level is
   `high`, `medium`, `low`, `info` or `pass`, as in [Levels](#levels).
2. Make the scanner collect what the rule needs, if it doesn't already. Scanners are one module per
   area: `tls.py`, `ssh.py`, `dnssec.py`, `jwks.py`, `inventory.py`, `code.py`, `cloud.py` and `sign.py`.
3. Raise it in the matching function in `pqscan/evaluate.py`, with the evidence as the detail:
   `add("INV-014", f"{path}: what was seen")`. When one finding lists several files, keys or
   resources, pass one stable key per occurrence as well (no line numbers), so `--baseline` sees a
   new one as new: `add("INV-014", _list(items, fmt), _keys(items, lambda i: i.path))`.
4. Add a unit test that should raise it and one that shouldn't. For live servers, add a lab
   scenario in `tests/lab/` as well.

Then regenerate the catalogue and run everything:

```bash
python3 pq_scan.py --list-rules > docs/RULES.md
./tests/check-before-push.sh
```

`tests/test_catalogue.py` fails if a rule is in `rules.py` but no check raises it, if code raises an
ID that isn't in `rules.py`, or if a rule is missing its title, detection, why or fix. The text, JSON,
Markdown, SARIF and CBOM outputs and the web UI pick up new rules automatically.

## Running it regularly

### A scan config

Put options and targets in one file and run `python3 pq_scan.py -c pq-scan.conf`:

```
# pq-scan.conf
profile = default          # or cnsa2
fail-on = never
dnssec = true
targets:
  www.example.com
  smtp://mail.example.com
  ssh://git.example.com
  code:.                   # paths are relative to this file
  gcp:my-project
```

Options are the command-line flags without `--` (`fail-on`, `timeout`, `jobs`, `resolver`,
`cafile`, `baseline` ...). Flags given on the command line win over the file, and targets on the
command line are added to the file's. `openssl` can't be set in a config file, only with
`--openssl`, and `pkcs11:` targets (which load a native library) only on the command line, so a
config from someone else can't choose a program or a library for pq-scan to run. The target `all` means everything on this machine:
`ssh-local:`, `truststores:`, `gpg:` and `signing:`.

### Compare with the last run

```bash
python3 pq_scan.py -c pq-scan.conf --format json --include-raw -o today.json --baseline last.json --fail-on-new high
```

The report starts with what is new and what was fixed since `last.json`. With `--fail-on-new`, the
exit code is 1 only if a finding that wasn't there before is at least that severe, so CI can stay
green while you work through findings you already know about. Findings are compared one
occurrence at a time (each file, key, dependency or cloud resource a finding lists, without line
numbers, so edits elsewhere in a file don't count), so a second private key or a second file with
the same problem counts as new even though it is reported under the same rule; so does every
finding on a target the baseline didn't have. A target that couldn't be scanned this time fixes
nothing: its earlier findings aren't reported as resolved. A baseline written by 0.7.2 or earlier
has no occurrences, so for it findings are counted per target and rule. If the baseline file doesn't exist yet (the first run), there is nothing
to compare and the run goes on. A file that isn't a pq-scan JSON result is an error, not an empty
baseline.

### Output formats

| `--format` | For |
|---|---|
| `text` (default), `markdown` | People. Markdown suits a job summary, a ticket or a wiki |
| `json` | Machines, and re-rendering later with `--from-json`. Add `--include-raw` to keep the scan data the next two need |
| `cbom` | A CycloneDX 1.6 cryptography bill of materials: every algorithm seen, its NIST quantum security level, and where it was seen; TLS protocols and certificates. Validated against the official schema |
| `sarif` | GitHub code scanning. Code findings point at the file and line; findings about servers or cloud accounts are attached to the config file |

### GitHub Actions

Copy [docs/github-workflow.yml](docs/github-workflow.yml) to `.github/workflows/pq-scan.yml` and
add a `pq-scan.conf` at the repository root. The step that matters is:

```yaml
- uses: techforum-repo/security-toolkit/pq-scan@pq-scan-v0.7.3
  with:
    fail-on-new: high
```

 On every push, pull request and a weekly schedule,
the action:

- scans with the config
- writes the Markdown report to the job summary
- uploads SARIF to the Security tab
- keeps the JSON, text, Markdown and CBOM reports as a build artifact
- stores the result in the Actions cache, so the next run reports what changed. Only a passing
  run that scanned every target becomes the new baseline, so a new finding keeps failing the job
  until it's fixed or you raise `fail-on-new`, and a target that was down for one run doesn't make
  its findings look new the next

Inputs: `config`, `targets`, `fail-on`, `fail-on-new` (default `high`), `compare`, `sarif` and
`profile`. TLS targets run through Docker on GitHub's runners, which have OpenSSL 3.0.

### Container image and pip

Published images are `ghcr.io/techforum-repo/pq-scan:<version>` and `:latest`, built by the
release workflow from each `pq-scan-v*` tag. To build your own from a clone:

```bash
docker build -t pq-scan .                                  # Alpine with OpenSSL 3.5, ssh, gpg, pkcs11-tool, git
docker run --rm pq-scan www.example.com

pip install .                                              # adds the pq-scan command
pq-scan --version
```

The image can scan websites, SSH servers, code and files you mount. To scan this machine's own
SSH keys, trust stores or GPG keyring, run pq-scan on the machine itself.

The web UI isn't offered in the container: it listens on 127.0.0.1 only, on purpose.

### A migration plan (optional, uses AI)

The scanner never uses AI. [skill/pq-migrate](skill/pq-migrate/SKILL.md) is a separate Claude
skill. It reads a JSON result and writes a plan with the config changes for the stack pq-scan
found, such as nginx curves, OpenSSH `KexAlgorithms`, Go versions and AWS policies. Each step
points back to a finding.

## Layout

| Path | Purpose |
|---|---|
| `pq_scan.py` | Entry point: CLI, target parsing, Docker fallback |
| `pqscan/openssl.py` | Finds an OpenSSL 3.5+ binary and runs `s_client` |
| `pqscan/tls.py` | The probes, and parsing handshakes and certificates |
| `pqscan/targets.py` | Target forms: which scanner, where to connect, which name to send |
| `pqscan/cloud.py` | Phase 6: AWS, Azure, GCP through their CLIs; PKCS#11 tokens |
| `pqscan/sign.py` | Phase 6: signed artifacts, signing certificates, SAML metadata, repository keys |
| `pqscan/code.py` | Phase 5: source patterns per language, config directives, runtime version table, git history |
| `pqscan/x509.py` | Pure-Python DER/X.509 and key parsing: names classical and post-quantum algorithms without OpenSSL |
| `pqscan/inventory.py` | Phase 4: folders, keystores, trust stores, PGP, Kubernetes, container images |
| `pqscan/ssh.py` | SSH: reads a server's KEXINIT, and local key files and configs |
| `pqscan/jwks.py`, `pqscan/dnssec.py` | Token signing keys (OIDC/JWKS) and DNSSEC (a small built-in DNS client) |
| `pqscan/classify.py` | Which groups and algorithms are PQ, hybrid or classical (TLS, SSH), and crypto library versions |
| `pqscan/rules.py` | The rule catalogue |
| `pqscan/evaluate.py` | Turns probe results into findings and a verdict |
| `pqscan/report.py` | Text, JSON and Markdown output, and the comparison with a baseline, all rendered from the JSON document (`--from-json` re-renders a saved result) |
| `pqscan/cbom.py`, `pqscan/sarif.py` | CycloneDX 1.6 CBOM and SARIF 2.1.0 output |
| `action.yml`, `docs/github-workflow.yml` | The GitHub Action and an example workflow that uses it |
| `Dockerfile`, `pyproject.toml` | Container image and pip package |
| `skill/pq-migrate/` | Optional AI skill: turns a result into a migration plan |
| `pqscan/ui.py`, `pqscan/ui_static/index.html` | The local web UI: server and single page |
| `docs/RULES.md` | The catalogue, generated |
| `tests/` | Unit tests on saved handshakes and synthetic results: `python3 -m unittest discover -s tests -t .` |
| `tests/check-before-push.sh` | Every check in one command: unit tests, lab, a real scan, Python 3.8, fresh copy, no keys or junk |
| `tests/lab/` | End-to-end lab in Docker, one local server or file per scenario: `./tests/lab/run-lab.sh` |

## Roadmap

### Phase 1: websites over TLS ✅ 0.1.0
- [x] CLI, target parsing (host, host:port, IPv6, URL, file), OpenSSL detection, Docker fallback
- [x] Algorithm tables and full rule catalogue
- [x] Probes in parallel, handshake and certificate parsing, trust anchor lookup, `--cafile`
- [x] Evaluation of every phase 1 rule, including `--profile cnsa2`
- [x] Text, JSON and Markdown reports; `--fail-on`; `--save-raw`
- [x] Local web UI with a section per category, run history and downloads
- [x] Unit tests on saved handshakes; lab covering every phase 1 rule except KX-004 (needs a middlebox) and ID-007 (needs a large chain)

### Phase 2: more endpoints ✅ 0.2.0
- [x] STARTTLS and implicit-TLS mail, directory, database and messaging ports
- [x] CDN edge vs origin (`name@address`), HTTP/3, default certificate without SNI
- [x] Dual certificates, client certificate requests and acceptable CAs
- [x] OIDC discovery and JWKS; DNSSEC DNSKEY and DS algorithms
- [x] Lab scenarios for each (HTTP/3 only against real sites: OpenSSL's s_server can't serve QUIC)
- HTML report: replaced by the web UI and the Markdown download

### Phase 3: SSH ✅ 0.3.0
- [x] Server KEXINIT (no login needed): key exchange, host keys, ciphers, MACs, Terrapin (strict kex)
- [x] `ssh_config` / `sshd_config` overrides, the client's effective settings, user keys, `authorized_keys`, passphrases
- [x] Lab: three OpenSSH 10 servers, a pre-2024 server, and two key directories

### Phase 4: files, keystores and trust stores ✅ 0.4.0
- [x] Certificate and key files (PEM, DER, PKCS#1, PKCS#8, SEC1, OpenSSH, PKCS#7), private CAs, unencrypted or world-readable keys, expired certificates
- [x] Keystores: PKCS#12 (protection and default passwords), JKS and JCEKS (read without a password)
- [x] Trust stores: OS bundles, macOS keychains, Java cacerts, Python certifi, NSS/Firefox; copies of public roots kept apart from private CAs
- [x] Kubernetes TLS secrets, mesh CA secrets, cert-manager; container image files and OpenSSL version; PGP files and keyrings
- Not covered: BKS (reported, not decoded), Windows certificate stores (use WSL plus `files:` on exported stores)

### Phase 5: code, dependencies and config ✅ 0.5.0
- [x] Code patterns per language (Java/Kotlin, Python, Go, JS/TS, C#, C/C++, Rust, PHP): classical key use, group pinning, broken crypto, PQ use
- [x] Committed private keys, keystores and private JWKs, in the tree and in git history
- [x] Runtime versions: Dockerfile base images (the OpenSSL each distribution ships), Go, JDK, .NET, Bouncy Castle, SBOMs; PQ libraries in lockfiles
- [x] nginx, Apache, HAProxy, Envoy, Traefik, Caddy, ingress-nginx; openssl.cnf, java.security, crypto-policies
- [x] Terraform, CloudFormation, Bicep TLS policies; strongSwan/Libreswan, WireGuard, OpenVPN
- Pattern-based, not a parser: every hit has a file, line and snippet to judge. Tested on a fixture repo with good and bad lines per language and config type, and on real repositories.

### Phase 6: cloud, key management and signing ✅ 0.6.0
- [x] AWS, Azure, Google Cloud: KMS keys, managed certificates, live TLS policies, secrets managers (read-only, existing CLI login)
- [x] PKCS#11 HSMs and smart cards (public objects, no login)
- [x] Code, firmware, container, package repository, document, email and SAML signing
- Tested with fake `aws`/`az`/`gcloud` commands returning JSON in each CLI's shape, a SoftHSM token in the lab, artifacts built with openssl, and real files: Ubuntu's Secure Boot shim, Eclipse JARs, the wireless regulatory database signature, Microsoft's SAML metadata, Google Cloud projects.

### Phase 7: running it regularly ✅ 0.7.0
- [x] Scan config (`-c`), `all` for everything on this machine, one combined report
- [x] CycloneDX 1.6 CBOM export (validated against the official schema), SARIF for code scanning (validated against SARIF 2.1.0)
- [x] Compare with the last run (`--baseline`, `--fail-on-new`); GitHub Action with cache-based comparison and a weekly schedule
- [x] pip package and container image (release workflow pushes the image to GHCR on a `pq-scan-v*` tag)
- [x] Optional AI skill that reads the JSON and writes a stack-specific migration plan, separate from the scanner

## Limitations

- Cloud scans need the provider's CLI and a login that can list and describe. Services that are
  switched off are reported as such (CLD-006), not as failures. Secret values are never read, so
  key material in a secrets manager is only recognised by name, tags or content type.
- AWS load balancer policies are rated by name (`...-PQ-...` policies include ML-KEM). For
  CloudFront, Azure Application Gateway and Google's load balancers, the provider chooses the key
  exchange, so pq-scan rates the minimum TLS version there; scan the domain itself to see the
  key exchange.
- Signatures are inventoried, not verified.

- Code scanning matches patterns; it doesn't follow data flow. A key size held in a variable, or
  crypto behind your own wrapper, isn't seen. Every hit shows the line so you can judge it.
- The runtime version table covers OpenSSL, Go, JDK, .NET and Bouncy Castle. Others (Node.js,
  Python `cryptography`, rustls) aren't rated yet rather than guessed.

- Phase 4 reads; it never decrypts. An encrypted PKCS#8 key without a certificate next to it is
  counted, but its type stays unknown.
- Firefox's built-in roots live inside the browser, not in `cert9.db`; `truststores:` lists only
  the certificates you added.
- macOS keychain reading (`security find-certificate`) is written to Apple's documented output,
  but not yet run on a Mac.

- HTTP/3 is probed with OpenSSL's QUIC client. A server without HTTP/3 just doesn't answer, so
  that probe waits up to 8 seconds.
- Post-quantum JWKS keys use the draft JOSE `AKP` key type; the label may change as the draft does.
- DNSSEC answers come from a resolver; a resolver that strips DNSSEC records gives an error, not a wrong answer.

- One vantage point. A CDN may answer differently from the origin behind it, or from another region.
- It sees only what OpenSSL's client can offer and what the server picks in reply. Pre-standard Kyber groups can't be offered by OpenSSL 3.5.
- Pattern-based code scanning finds direct API use, not crypto hidden behind wrappers or reflection.
