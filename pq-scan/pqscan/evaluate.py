"""Turn one target's probe results (tls.ScanResult) into findings and a verdict."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import classify as C
from . import x509
from .rules import BY_ID, SEVERITIES, Finding
from .tls import Cert, ScanResult, parse_date

CHAIN_SIZE_WARN = 10_000          # bytes of certificates sent (ID-007)
MAX_LEAF_DAYS = 398               # HY-006
SIG_PROBES = ("sig_rsa", "sig_ec", "sig_mldsa")
LEGACY_PROBES = ("tls1_2", "tls1_2_krsa", "tls1_2_dhe", "tls1_2_broken", "tls1_1", "tls1_0")
ERROR_RULES = {"dns": "ER-001", "connect": "ER-002", "timeout": "ER-002", "not-tls": "ER-003", "unexpected": "ER-004"}


@dataclass
class Verdict:
    kex: str = "unknown"          # "hybrid (X25519MLKEM768)", "classical (X25519)", "failed"
    kex_safe: bool | None = None
    identity: str = "unknown"     # "classical (ECDSA P-256 leaf, root ECDSA P-384)"
    identity_safe: bool | None = None
    worst: str = "pass"


@dataclass
class Evaluation:
    target: str
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)
    scan: ScanResult | None = None

    def to_dict(self, include_scan: bool = True) -> dict:
        out = {"target": self.target, "kind": getattr(self.scan, "kind", "tls"),
               "error": self.scan.error if self.scan else None,
               "verdict": self.verdict.__dict__, "findings": [f.to_dict() for f in self.findings]}
        if include_scan and self.scan:
            out["scan"] = self.scan.to_dict()
        return out


def _is_sha1_md5(sig: str) -> bool:
    s = sig.lower()
    return "sha1" in s or "md5" in s


def _fmt_days(td_days: float) -> str:
    return f"{int(td_days)} days"


def evaluate(scan: ScanResult, profile: str = "default", expiry_days: int = 30,
             now: datetime | None = None) -> Evaluation:
    now = now or datetime.now(timezone.utc)
    out: list[Finding] = []
    v = Verdict()

    def add(rule_id: str, detail: str = "") -> None:
        r = BY_ID[rule_id]
        if r.profile in ("default", profile):
            out.append(Finding(r, detail))

    if scan.error:
        add(ERROR_RULES.get(scan.error, "ER-002"), f"{scan.host}:{scan.port}: {scan.error}")
        v.kex = v.identity = "not scanned"
        return _finish(scan, v, out)

    p = scan.probes
    d = p["default"]
    ok = lambda name: name in p and p[name].ok                       # noqa: E731

    # ---------------------------------------------------------------- key exchange
    pq_ok = [g for g in C.PROBE_GROUPS if ok(f"group:{g}")]
    legacy_ok = [n for n in LEGACY_PROBES if ok(n)]
    pq_note = "PQ groups accepted alone: " + (", ".join(pq_ok) if pq_ok else "none")

    if not d.ok:
        v.kex = "failed"
        if pq_ok and not ok("classical_only"):
            v.kex, v.kex_safe = f"{C.classify_group(pq_ok[0])} ({pq_ok[0]}), default client can't connect", True
            add("KX-008", f"default and classical-only handshakes failed. {pq_note}")
        elif ok("classical_only"):
            add("KX-004", f"default handshake failed ({d.error}{': ' + d.alert if d.alert else ''}); "
                          f"classical-only handshake succeeded. {pq_note}")
        elif legacy_ok:
            v.kex = "failed for a modern client"
            add("PR-008", f"default handshake failed ({d.error}{': ' + d.alert if d.alert else ''}); "
                          f"succeeded with: {', '.join(legacy_ok)}")
        else:
            add("ER-003", f"no handshake succeeded ({d.error}{': ' + d.alert if d.alert else ''})")
    else:
        cat = C.classify_group(d.group)
        v.kex_safe = C.is_quantum_safe(cat)
        v.kex = f"{cat} ({d.group or '?'})"
        if v.kex_safe:
            add("KX-007", f"negotiated {d.group}. {pq_note}")
        elif pq_ok:
            add("KX-002", f"negotiated {d.group} although {', '.join(pq_ok)} works when offered alone")
        else:
            add("KX-001", f"negotiated {d.group or 'unknown group'} ({d.protocol}). {pq_note}")
        if d.hrr:
            add("KX-005", f"HelloRetryRequest before settling on {d.group}")
    if pq_ok and "X25519MLKEM768" not in pq_ok:
        add("KX-003", pq_note)
    pure = [g for g in pq_ok if g in C.PQ_GROUPS]
    if pure:
        add("KX-006", "accepted: " + ", ".join(pure))

    # ---------------------------------------------------------------- protocols and ciphers
    if not ok("tls1_3") and legacy_ok:
        add("PR-001", "TLS 1.3 handshake failed; older versions work")
    if ok("tls1_2"):
        add("PR-002", f"TLS 1.2 accepted ({p['tls1_2'].cipher}, {p['tls1_2'].group or 'no ECDHE'})")
    old = [v_ for n, v_ in (("tls1_1", "TLS 1.1"), ("tls1_0", "TLS 1.0")) if ok(n)]
    if old:
        add("PR-003", " and ".join(old) + " accepted")
    if ok("tls1_2_krsa"):
        add("PR-004", f"accepted {p['tls1_2_krsa'].cipher}")
    if ok("tls1_2_dhe"):
        bits = p["tls1_2_dhe"].temp_key_bits
        if bits and bits < 2048:
            add("PR-005", f"{p['tls1_2_dhe'].cipher} with a {bits}-bit DH group")
    if ok("tls1_2_broken"):
        add("PR-006", f"accepted {p['tls1_2_broken'].cipher}")
    if d.ok and d.cipher and ("AES_128" in d.cipher or "AES128" in d.cipher):
        add("PR-007", f"default suite {d.cipher}")

    # ---------------------------------------------------------------- identity
    certs: list[Cert] = d.certs
    if certs:
        _identity(certs, d.peer_sig, scan, v, add)
    if d.ok and d.verify and d.verify != "OK":
        add("HY-005", d.verify)

    # ---------------------------------------------------------------- hygiene
    for i, c in enumerate(certs):
        name = "leaf" if i == 0 else f"cert {i} ({_cn(c.subject)})"
        if c.key_alg.lower().startswith("rsa") and c.key_bits and c.key_bits < 2048:
            add("HY-001", f"{name}: RSA {c.key_bits}")
        if not c.self_signed and _is_sha1_md5(c.sig_alg):
            add("HY-002", f"{name}: {c.sig_alg}")
        nb, na = parse_date(c.not_before), parse_date(c.not_after)
        if (na and now > na) or (nb and now < nb):
            add("HY-003", f"{name}: valid {c.not_before} to {c.not_after}")
        elif na and (na - now).total_seconds() < expiry_days * 86400:
            add("HY-004", f"{name}: expires {c.not_after} (in {_fmt_days((na - now).total_seconds() / 86400)})")
        if i == 0 and nb and na and (na - nb).days > MAX_LEAF_DAYS and not c.self_signed:
            add("HY-006", f"leaf valid for {(na - nb).days} days")

    # ---------------------------------------------------------------- phase 2: endpoints
    leaf = d.certs[0] if d.certs else None
    if scan.service != "https" and d.ok and not v.kex_safe:
        add("EP-004", f"{scan.service}: negotiated {d.group or 'unknown group'}. {pq_note}")
    q = p.get("quic")
    if q is not None and q.ok and q.group != (d.group if d.ok else None):
        add("EP-002", f"HTTP/3 negotiated {q.group or 'an unknown group'} ({C.classify_group(q.group)}); "
                      f"TLS over TCP negotiated {d.group if d.ok else 'nothing'}")
    ns = p.get("no_sni")
    if ns is not None and d.ok:
        if not ns.ok:
            add("EP-003", f"handshake without SNI fails ({ns.alert or ns.error})")
        elif ns.certs and leaf and ns.certs[0].subject != leaf.subject:
            add("EP-003", f"without SNI: {_cn(ns.certs[0].subject)} ({ns.certs[0].key_label}); "
                          f"with SNI: {_cn(leaf.subject)} ({leaf.key_label})")
    served: dict[str, Cert] = {}
    for c in ([leaf] if leaf else []) + [p[n].certs[0] for n in SIG_PROBES if ok(n) and p[n].certs]:
        served.setdefault(_family(c), c)
    if len(served) > 1:
        add("ID-008", "; ".join(f"{fam}: {_cn(c.subject)} ({c.key_label})" for fam, c in served.items()))
    # An optional request with no CA names is common on mail servers and says nothing about a client CA.
    if d.client_cert_requested and (d.client_cert_required or d.client_ca_names):
        add("ID-009", f"client certificate {'required' if d.client_cert_required else 'requested (optional)'}; "
                      f"acceptable CAs: {', '.join(d.client_ca_names) or 'none listed'}")

    # ---------------------------------------------------------------- CNSA 2.0
    if profile == "cnsa2" and d.ok:
        if not any(g in C.CNSA2_GROUPS for g in pq_ok):
            add("CN-001", pq_note)
        sigs = [certs[0].key_alg] if certs else []
        sigs += [c.sig_alg for c in certs if not c.self_signed]
        if not sigs or any(s.lower() not in C.CNSA2_SIGS for s in sigs):
            add("CN-002", "leaf key and chain signatures: " + ", ".join(sigs or ["none"]))
        if d.cipher and "AES_256" not in d.cipher and "AES256" not in d.cipher:
            add("CN-003", f"negotiated {d.cipher}")

    return _finish(scan, v, out)


def _cn(dn: str) -> str:
    for part in dn.split(","):
        part = part.strip()
        if part.startswith("CN="):
            return part[3:]
    return dn


def _identity(certs: list[Cert], peer_sig: str | None, scan: ScanResult, v: Verdict, add) -> None:
    leaf = certs[0]
    leaf_cat = C.classify_sig(leaf.key_alg)
    # Signatures that matter: each non-self-signed cert's signature, plus the handshake signature.
    signed = [c for c in certs if not c.self_signed]
    sig_cats = [(c, C.classify_sig(c.sig_alg)) for c in signed]
    classical_sigs = [c for c, cat in sig_cats if cat == C.CLASSICAL]
    peer_cat = C.classify_sig(peer_sig)
    anchor = scan.anchor
    anchor_cat = C.classify_sig(anchor.key_alg) if anchor else C.UNKNOWN

    if leaf_cat == C.CLASSICAL:
        add("ID-001", f"leaf {_cn(leaf.subject)}: {leaf.key_label}")
    if peer_cat == C.CLASSICAL:
        add("ID-002", f"handshake signature {peer_sig}")
    if classical_sigs:
        add("ID-003", "; ".join(f"{_cn(c.subject)} signed with {c.sig_alg}" for c in classical_sigs))
    if anchor and anchor_cat == C.CLASSICAL:
        add("ID-004", f"root {_cn(anchor.subject)}: {anchor.key_label}")

    pq_keys = [c for c in certs if C.is_quantum_safe(C.classify_sig(c.key_alg))]
    if pq_keys and (classical_sigs or anchor_cat == C.CLASSICAL):
        weak = [f"{_cn(c.subject)} ({c.sig_alg})" for c in classical_sigs]
        if anchor_cat == C.CLASSICAL:
            weak.append(f"root {_cn(anchor.subject)} ({anchor.key_label})")
        add("ID-005", "PQ keys on " + ", ".join(_cn(c.subject) for c in pq_keys) + "; classical above: " + ", ".join(weak))

    all_safe = (C.is_quantum_safe(leaf_cat) and not classical_sigs and C.is_quantum_safe(peer_cat)
                and anchor_cat != C.CLASSICAL)
    if all_safe:
        add("ID-006", f"leaf {leaf.key_label}, handshake {peer_sig}")
    size = sum(c.der_bytes for c in certs)
    if size > CHAIN_SIZE_WARN:
        add("ID-007", f"{len(certs)} certificates, {size:,} bytes")

    v.identity_safe = all_safe
    parts = [f"{leaf.key_label} leaf"]
    if anchor:
        parts.append(f"root {anchor.key_label}")
    label = "post-quantum" if all_safe else ("mixed" if pq_keys else "classical")
    v.identity = f"{label} ({', '.join(parts)})"


def _family(c: Cert) -> str:
    a = c.key_alg.lower()
    if a == "id-ecpublickey":
        return "ECDSA"
    if a.startswith("rsa"):
        return "RSA"
    if a.startswith("ml-dsa"):
        return "ML-DSA"
    return c.key_alg


def _settle(ev: Evaluation) -> Evaluation:
    """Sort findings by severity and set the verdict's worst severity."""
    order = {s: i for i, s in enumerate(SEVERITIES)}
    ev.findings.sort(key=lambda f: (order[f.severity], f.rule.id))
    real = [f.severity for f in ev.findings if f.severity not in ("info", "pass")]
    if ev.scan and ev.scan.error:
        ev.verdict.worst = "not scanned"
    elif real:
        ev.verdict.worst = min(real, key=order.get)
    else:                       # nothing to fix: "pass" if something was done right, "none" if there were only facts
        ev.verdict.worst = "pass" if any(f.severity == "pass" for f in ev.findings) else "none"
    return ev


def _finish(scan, v: Verdict, out: list[Finding]) -> Evaluation:
    return _settle(Evaluation(scan.target, v, out, scan))


def _adder(out: list[Finding], profile: str = "default"):
    def add(rule_id: str, detail: str = "", where=None) -> None:
        r = BY_ID[rule_id]
        if r.profile in ("default", profile):
            out.append(Finding(r, detail, where=list(where or [])))
    return add


# ---------------------------------------------------------------- across targets (EP-001)

def _kex_text(ev: Evaluation) -> str:
    return ev.verdict.kex


def _leaf_text(ev: Evaluation) -> str:
    certs = ev.scan.probes["default"].certs
    return f"{_cn(certs[0].subject)} ({certs[0].key_label})" if certs else "no certificate"


def compare_origins(evals: list[Evaluation]) -> None:
    """For each name scanned both directly (the edge) and as name@address (the origin), report
    differences on the origin's result."""
    by_name: dict[str, list[Evaluation]] = {}
    for e in evals:
        s = e.scan
        if isinstance(s, ScanResult) and not s.error and s.servername:
            by_name.setdefault(s.servername.lower(), []).append(e)
    for group in by_name.values():
        edges = [e for e in group if not e.scan.via_ip]
        if not edges:
            continue
        edge = edges[0]
        for o in (e for e in group if e.scan.via_ip):
            diffs = []
            if _kex_text(edge) != _kex_text(o):
                diffs.append(f"key exchange: edge {_kex_text(edge)}, origin {_kex_text(o)}")
            if _leaf_text(edge) != _leaf_text(o):
                diffs.append(f"certificate: edge {_leaf_text(edge)}, origin {_leaf_text(o)}")
            if diffs:
                o.findings.append(Finding(BY_ID["EP-001"], f"compared with {edge.target}: " + "; ".join(diffs)))
                _settle(o)


# ---------------------------------------------------------------- token signing keys

def evaluate_jwks(scan, profile: str = "default") -> Evaluation:
    out: list[Finding] = []
    add = _adder(out, profile)
    v = Verdict(kex="n/a")
    if scan.error:
        add(ERROR_RULES.get(scan.error, "ER-004"), scan.error_detail or scan.error)
        v.kex = v.identity = "not scanned"
        return _finish(scan, v, out)
    keys = scan.keys
    classical = [k for k in keys if k.category == C.CLASSICAL]
    pq = [k for k in keys if k.category == C.PQ]
    weak = [k for k in keys if k.kty == "oct" or (k.kty == "RSA" and k.bits and k.bits < 2048)]
    problems = [f"{k.kid or '?'}: {k.label}" for k in weak]
    if "none" in (a.lower() for a in scan.token_algs):
        problems.append("discovery advertises alg none")
    if problems:
        add("EP-007", "; ".join(problems))
    if classical:
        add("EP-005", f"{len(classical)} of {len(keys)} keys: " +
            ", ".join(f"{k.kid or '?'} ({k.label}{', ' + k.alg if k.alg else ''})" for k in classical))
    if keys and len(pq) == len(keys):
        add("EP-010", ", ".join(k.label for k in pq))
    if not keys:
        add("ER-004", f"{scan.jwks_uri}: no keys")
    counts: dict[str, int] = {}
    for k in keys:
        counts[k.label] = counts.get(k.label, 0) + 1
    summary = ", ".join(f"{lbl} ×{n}" if n > 1 else lbl for lbl, n in counts.items()) or "no keys"
    v.identity_safe = bool(keys) and len(pq) == len(keys)
    v.identity = f"{'post-quantum' if v.identity_safe else 'classical' if classical else 'unknown'} ({summary})"
    return _finish(scan, v, out)


# ---------------------------------------------------------------- DNSSEC

def evaluate_dns(scan, profile: str = "default") -> Evaluation:
    from .dnssec import ALGORITHMS, DEPRECATED
    out: list[Finding] = []
    add = _adder(out, profile)
    v = Verdict(kex="n/a")
    if scan.error:
        add(ERROR_RULES.get(scan.error, "ER-004"), scan.error_detail or scan.error)
        v.kex = v.identity = "not scanned"
        return _finish(scan, v, out)
    algs = sorted({k.algorithm for k in scan.keys} | set(scan.ds_algorithms))
    names = ", ".join(f"{ALGORITHMS.get(a, a)} ({a})" for a in algs)
    if not scan.keys:
        add("EP-009", f"zone {scan.zone} has no DNSKEY records (not signed)")
        v.identity = f"unsigned (zone {scan.zone})"
        return _finish(scan, v, out)
    if not scan.ds_algorithms:
        add("EP-009", f"zone {scan.zone} publishes DNSKEYs but the parent has no DS record, so resolvers don't validate it")
    dep = [a for a in algs if a in DEPRECATED]
    if dep:
        add("EP-008", ", ".join(f"{ALGORITHMS.get(a, a)} ({a})" for a in dep))
    add("EP-006", f"zone {scan.zone}: {names}")
    v.identity_safe = False
    v.identity = f"classical ({names}{'' if scan.ds_algorithms else ', no DS'})"
    return _finish(scan, v, out)


# ---------------------------------------------------------------- SSH

def _ssh_weak(ciphers: list[str], macs: list[str]) -> list[str]:
    bad = [c for c in ciphers if c.startswith(C.SSH_WEAK_CIPHERS_PREFIX)]
    return bad + [m for m in macs if m in C.SSH_WEAK_MACS]


def _key_summary(keys) -> str:
    counts: dict[str, int] = {}
    for k in keys:
        counts[k.label] = counts.get(k.label, 0) + 1
    return ", ".join(f"{lbl} ×{n}" if n > 1 else lbl for lbl, n in counts.items()) or "none found"


def _openssh_version(text: str) -> tuple[int, int] | None:
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def evaluate_ssh(scan, profile: str = "default") -> Evaluation:
    out: list[Finding] = []
    add = _adder(out, profile)
    v = Verdict()
    if scan.error:
        add(ERROR_RULES.get(scan.error, "ER-004"), scan.error_detail or scan.error)
        v.kex = v.identity = "not scanned"
        return _finish(scan, v, out)
    kex = [k for k in scan.kex if not k.startswith(C.SSH_PSEUDO_KEX)]
    pq = [k for k in kex if C.classify_ssh_kex(k) == C.HYBRID]
    software = scan.banner.split("-", 2)[-1] if scan.banner else "unknown"
    if pq:
        add("SSH-008", f"offered: {', '.join(pq)} ({software})")
        v.kex, v.kex_safe = f"hybrid ({pq[0]})", True
    else:
        add("SSH-001", f"{software} offers: {', '.join(kex[:6])}{' …' if len(kex) > 6 else ''}")
        v.kex, v.kex_safe = f"classical ({kex[0] if kex else '?'})", False
    weak_kex = [k for k in kex if k in C.SSH_WEAK_KEX]
    if weak_kex:
        add("SSH-002", ", ".join(weak_kex))

    algs = scan.host_key_algs
    problems = []
    if "ssh-dss" in algs:
        problems.append("ssh-dss (DSA) host key")
    if "ssh-rsa" in algs and not any(a.startswith("rsa-sha2-") for a in algs):
        problems.append("RSA host key signs only with SHA-1 (ssh-rsa)")
    problems += [f"{k.label} host key" for k in scan.host_keys if k.type == "ssh-rsa" and k.bits and k.bits < 2048]
    if problems:
        add("SSH-004", "; ".join(problems))
    keys_text = _key_summary(scan.host_keys) if scan.host_keys else \
        ", ".join(sorted({a.split("-cert")[0] for a in algs if not a.startswith("rsa-sha2-")})) or "unknown"
    add("SSH-003", f"host keys: {keys_text}")

    weak = _ssh_weak(scan.ciphers, scan.macs)
    if weak:
        add("SSH-005", ", ".join(weak))
    chacha = "chacha20-poly1305@openssh.com" in scan.ciphers
    cbc_etm = any("-cbc" in c for c in scan.ciphers) and any(m.endswith("-etm@openssh.com") for m in scan.macs)
    if (chacha or cbc_etm) and "kex-strict-s-v00@openssh.com" not in scan.kex:
        add("SSH-009", ("chacha20-poly1305" if chacha else "CBC with -etm MACs") + " offered without strict key exchange")
    v.identity_safe = False
    v.identity = f"classical ({keys_text})"
    return _finish(scan, v, out)


def evaluate_ssh_local(scan, profile: str = "default") -> Evaluation:
    out: list[Finding] = []
    add = _adder(out, profile)
    v = Verdict()
    if scan.error:
        add(ERROR_RULES.get(scan.error, "ER-004"), scan.error_detail or scan.error)
        v.kex = v.identity = "not scanned"
        return _finish(scan, v, out)

    # the client
    ver = _openssh_version(scan.client_version)
    if ver and ver < (9, 0):
        add("SSH-001", f"local client {scan.client_version.split(',')[0]} has no post-quantum key exchange")
    eff = [k for k in scan.effective_kex if not k.startswith(C.SSH_PSEUDO_KEX)]
    if eff:
        pq = [k for k in eff if C.classify_ssh_kex(k) == C.HYBRID]
        if pq and C.classify_ssh_kex(eff[0]) == C.HYBRID:
            add("SSH-008", f"client prefers {eff[0]}")
            v.kex, v.kex_safe = f"hybrid ({eff[0]})", True
        elif pq:
            add("SSH-006", f"effective client KexAlgorithms puts {eff[0]} before {pq[0]}")
            v.kex, v.kex_safe = f"classical first ({eff[0]})", False
        else:
            add("SSH-006", f"effective client KexAlgorithms has no hybrid: {', '.join(eff[:4])} …")
            v.kex, v.kex_safe = f"classical ({eff[0]})", False
    else:
        v.kex = "ssh client not found"

    # config overrides
    for st in scan.settings:
        vals = st.value.split(",")
        where = f"{st.file}:{st.line}"
        if st.key == "kexalgorithms" and not st.value.startswith(("+", "^", "-")):
            if not any(C.classify_ssh_kex(x) == C.HYBRID for x in vals):
                add("SSH-006", f"{where}: KexAlgorithms {st.value}")
        if st.key in ("kexalgorithms",) and st.value.startswith(("+", "^")):
            weak = [x for x in vals if x.lstrip("+^") in C.SSH_WEAK_KEX]
            if weak:
                add("SSH-002", f"{where}: adds {', '.join(w.lstrip('+^') for w in weak)}")
        if st.key in ("ciphers", "macs"):
            weak = _ssh_weak([x.lstrip("+^") for x in vals], [x.lstrip("+^") for x in vals]) if not st.value.startswith("-") else []
            if weak:
                add("SSH-005", f"{where}: {st.key} {', '.join(weak)}")
        if st.key in ("hostkeyalgorithms", "pubkeyacceptedalgorithms") and not st.value.startswith("-"):
            old = [x.lstrip("+^") for x in vals if x.lstrip("+^") in ("ssh-rsa", "ssh-dss")]
            if old:
                add("SSH-004", f"{where}: {st.key} allows {', '.join(old)}")

    # keys
    old = [k for k in scan.keys if k.type == "ssh-dss" or (k.type == "ssh-rsa" and k.bits and k.bits < 3072)]
    if old:
        add("SSH-007", "; ".join(f"{os.path.basename(k.source)} ({k.label}{', may log in' if k.role == 'authorized' else ''})" for k in old))
    plain = [k for k in scan.keys if k.private and k.encrypted is False]
    if plain:
        add("SSH-010", ", ".join(os.path.basename(k.source) for k in plain))
    v.identity_safe = False if scan.keys else None
    v.identity = f"classical ({_key_summary(scan.keys)})" if scan.keys else "no keys found"
    return _finish(scan, v, out)


# ---------------------------------------------------------------- inventory (phase 4)

def _list(items, fmt, limit=8) -> str:
    shown = [fmt(i) for i in items[:limit]]
    more = len(items) - limit
    return "; ".join(shown) + (f"; and {more} more" if more > 0 else "")


def _keys(items, fmt) -> list[str]:
    """One key per occurrence, for comparing with a baseline: stable across runs, so no line numbers."""
    return [fmt(i) for i in items]


def _labels(items) -> str:
    counts: dict[str, int] = {}
    for i in items:
        counts[i.label] = counts.get(i.label, 0) + 1
    top = sorted(counts.items(), key=lambda kv: -kv[1])
    return ", ".join(f"{k} ×{n}" if n > 1 else k for k, n in top[:5]) + (" …" if len(top) > 5 else "")


def _version_tuple(s: str):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", s)
    return tuple(int(x) for x in m.groups()) if m else None


def evaluate_inventory(scan, profile: str = "default") -> Evaluation:
    out: list[Finding] = []
    add = _adder(out, profile)
    v = Verdict(kex="—")
    if scan.error:
        add(ERROR_RULES.get(scan.error, "ER-004"), scan.error_detail or scan.error)
        v.identity = "not scanned"
        return _finish(scan, v, out)
    roots = [i for i in scan.items if getattr(i, "public_root", False)]
    items = [i for i in scan.items if not getattr(i, "public_root", False)]
    classical = [i for i in items if i.category == C.CLASSICAL]
    pq = [i for i in items if i.category in (C.PQ, C.HYBRID)]
    files = [i for i in classical if i.container in ("pem", "der", "pkcs7", "openssh")
             and i.what in ("certificate", "CA certificate", "private key", "public key", "CSR")]
    hidden = [i for i in items if i.what == "private key" and i.category == C.UNKNOWN and i.encrypted]
    if files:
        add("INV-001", f"{len(files)} item(s): {_labels(files)}"
            + (f", plus {len(hidden)} encrypted key(s) whose type needs the passphrase" if hidden else "") + ". "
            + _list(files, lambda i: f"{i.path} ({i.what}, {i.label}{', ' + x509.common_name(i.subject) if i.subject else ''})", 5),
            _keys(files, lambda i: f"{i.path}: {i.what} {i.label} {i.subject or ''}".rstrip()))
    cas = [i for i in classical if i.is_ca and not i.expired and i.container not in ("k8s",)]
    if cas:
        add("INV-002", _list(cas, lambda i: f"{x509.common_name(i.subject)} ({i.label}, until {i.not_after}"
                                              f"{', root' if i.self_signed else ''}) in {i.path}", 5),
            _keys(cas, lambda i: f"{i.path}: {i.subject} {i.label}"))
    ks_items = [i for i in classical if i.container in ("pkcs12", "jks", "jceks")]
    if ks_items:
        add("INV-003", f"{len(ks_items)} entr{'y' if len(ks_items) == 1 else 'ies'}: {_labels(ks_items)}. "
            + _list(ks_items, lambda i: f"{i.path} ({i.what}, {i.label}{', ' + i.note if i.note else ''})", 6),
            _keys(ks_items, lambda i: f"{i.path}: {i.what} {i.label} {i.subject or ''}".rstrip()))
    legacy = [k for k in scan.keystores if k.legacy and (k.private_keys or k.format != "jks") and not k.error]
    if legacy:
        add("INV-004", _list(legacy, lambda k: f"{k.path} ({k.format.upper()}{': ' + k.protection if k.protection else ''})", 5),
            _keys(legacy, lambda k: k.path))
    def store_line(s):
        if not s.count:
            return f"{s.path}: no certificates you added"
        return (f"{s.path}: {s.count} roots ("
                             + ", ".join(f"{k} ×{n}" for k, n in list(s.by_key.items())[:4])
                             + f"), {s.post_quantum} post-quantum"
                             + (f", {s.weak} weak" if s.weak else "") + (f", {s.expired} expired" if s.expired else "")
                             + (f", expiring {s.earliest} to {s.latest}" if s.earliest else ""))
    if scan.stores or roots:
        lines = [store_line(s) for s in scan.stores]
        if roots:
            lines.append(f"{len(roots)} loose copies of public roots ({_labels(roots)}), e.g. {roots[0].path}")
        add("INV-005", "; ".join(lines[:10]) + (f"; and {len(lines) - 10} more" if len(lines) > 10 else ""))
    stale = [s for s in scan.stores if s.expired]
    if stale:
        add("INV-013", _list(stale, lambda s: f"{s.path} ({s.expired} expired root{'s' if s.expired > 1 else ''}, {s.count} in all)", 5),
            _keys(stale, lambda s: s.path))
    exposed = [i for i in items if i.what == "private key" and i.container not in ("k8s", "pkcs12", "jks", "jceks")
               and (i.encrypted is False or i.open_perms)]
    if exposed:
        def why(i):
            r = [w for w, on in (("no passphrase", i.encrypted is False), ("readable by every user", i.open_perms)) if on]
            return f"{i.path} ({i.label}: {', '.join(r)})"
        add("INV-006", _list(exposed, why, 8), _keys(exposed, lambda i: f"{i.path}: {i.label}"))
    k8s = [i for i in classical if i.container in ("k8s", "cert-manager")]
    if k8s:
        add("INV-007", f"{len(k8s)} item(s): {_labels(k8s)}. " + _list(k8s, lambda i: f"{i.path} ({i.what}{', ' + i.note if i.note else ''})", 6),
            _keys(k8s, lambda i: f"{i.path}: {i.what} {i.label} {i.subject or ''}".rstrip()))
    old_libs = [lib for lib in scan.libraries if (_version_tuple(lib) or (9,)) < (3, 5, 0)]
    new_libs = [lib for lib in scan.libraries if lib not in old_libs]
    if old_libs:
        add("INV-008", "; ".join(old_libs) + ": no ML-KEM (OpenSSL 3.5+ needed)")
    elif scan.kind == "image" and not scan.libraries:
        add("INV-008", "no OpenSSL library found in the image (it may use another TLS library, or a static binary)")
    pgp = [i for i in classical if i.container in ("pgp", "gpg")]
    if pgp:
        keyring = [i for i in pgp if i.container == "gpg"]
        own = [i for i in keyring if "secret" in i.what]
        others = [i for i in keyring if i not in own and i.what == "PGP key"]
        desc = lambda i: (f"{i.subject or i.path} ({i.label}{', expires ' + i.not_after if i.not_after else ''}"
                          f"{', expired' if i.expired else ''}{', ' + i.note if i.note else ''})")
        parts = []
        if own:
            parts.append(f"your keys: {_list([i for i in own if i.what == 'PGP secret key'] or own, desc, 5)}")
        if others:
            parts.append(f"other people's public keys: {len(others)} ({_labels(others)})")
        files = [i for i in pgp if i.container == "pgp"]
        if files:
            parts.append(_list(files, lambda i: f"{i.path} ({i.what}, {i.label}{', ' + i.subject if i.subject else ''})", 5))
        add("INV-009", "; ".join(parts))
    if pq or new_libs:
        add("INV-010", "; ".join(filter(None, [f"{len(pq)} item(s): {_labels(pq)}" if pq else "",
                                               "; ".join(f"{lib} supports ML-KEM" for lib in new_libs)])))
    defaults = [k for k in scan.keystores if k.default_password and k.private_keys]
    if defaults:
        add("INV-011", _list(defaults, lambda k: f"{k.path} opens with {k.default_password!r}", 5), _keys(defaults, lambda k: k.path))
    expired = [i for i in items if i.expired and i.container not in ("gpg",)]
    if expired:
        add("INV-012", _list(expired, lambda i: f"{i.path} ({x509.common_name(i.subject)}, expired {i.not_after})", 5),
            _keys(expired, lambda i: f"{i.path}: {i.subject} {i.not_after}"))
    unread = [k for k in scan.keystores if k.error]
    if unread:
        add("ER-005", _list(unread, lambda k: f"{k.path}: {k.error}", 5))
    for n in scan.notes:
        if "no trust stores" in n or "permission denied" in n or "could not be opened" in n:
            add("ER-005", n)

    rows = classical + pq
    if not rows and not scan.stores and not roots:
        v.identity = "nothing found" if scan.kind != "image" else (
            "post-quantum ready library" if new_libs else "no keys or certificates")
        v.identity_safe = None
    elif not rows:
        v.identity = f"trust stores only ({sum(s.count for s in scan.stores) + len(roots)} roots)"
        v.identity_safe = all(s.post_quantum == s.count for s in scan.stores) and not roots
    elif classical and pq:
        v.identity, v.identity_safe = f"mixed ({len(pq)} post-quantum, {len(classical)} classical)", False
    elif pq:
        v.identity, v.identity_safe = f"post-quantum ({_labels(pq)})", True
    else:
        v.identity, v.identity_safe = f"classical ({_labels(classical)})", False
    return _finish(scan, v, out)


# ---------------------------------------------------------------- code (phase 5)

def _where(h) -> str:
    loc = f"{h.path}:{h.line}" if h.line else h.path
    return f"{loc} {h.what}" + (" (test)" if h.test else "")


def evaluate_code(scan, profile: str = "default") -> Evaluation:
    out: list[Finding] = []
    add = _adder(out, profile)
    v = Verdict()
    if scan.error:
        add(ERROR_RULES.get(scan.error, "ER-004"), scan.error_detail or scan.error)
        v.kex = v.identity = "not scanned"
        return _finish(scan, v, out)
    by_rule: dict[str, list] = {}
    for h in scan.hits:
        by_rule.setdefault(h.rule, []).append(h)
    for rule in ("CODE-004", "CODE-003", "CFG-002", "CODE-002", "CFG-001", "CFG-003", "CFG-004", "CFG-005", "CODE-001", "CODE-006"):
        hits = sorted(by_rule.get(rule, []), key=lambda h: (h.test, h.path, h.line))
        if hits:
            files = len({h.path for h in hits})
            tests = sum(h.test for h in hits)
            head = f"{len(hits)} place(s) in {files} file(s)" + (f", {tests} in tests" if tests else "") + ": "
            if tests == len(hits) and rule != "CODE-004":
                # Test code isn't shipped, so weak crypto there is a fact, not a risk. A committed private key is
                # still a leaked key, so CODE-004 keeps its severity.
                if BY_ID[rule].profile in ("default", profile):
                    out.append(Finding(BY_ID[rule], "only in test files: " + head + _list(hits, _where, 6), level="info"))
            else:
                add(rule, head + _list(hits, _where, 6), _keys(hits, lambda h: f"{h.path}: {h.what}"))
    no_pq = [d for d in scan.deps if d.status == "no-pq"]
    pq_api = [d for d in scan.deps if d.status == "pq-api"]
    pq_ok = [d for d in scan.deps if d.status in ("pq-default", "pq-lib")]
    dep = lambda d: f"{d.path}:{d.line} {d.name} {d.version}".rstrip() + (f" ({d.note})" if d.note else "")
    if no_pq:
        add("DEP-001", _list(no_pq, dep, 6), _keys(no_pq, lambda d: f"{d.path}: {d.name}"))
    if pq_api:
        add("DEP-002", _list(pq_api, dep, 6), _keys(pq_api, lambda d: f"{d.path}: {d.name}"))
    pq_code = by_rule.get("CODE-005", [])
    if pq_code or pq_ok:
        add("CODE-005", "; ".join(filter(None, [_list(pq_code, _where, 4) if pq_code else "", _list(pq_ok, dep, 4) if pq_ok else ""])))
    if scan.git_history and not scan.git_history.startswith("checked"):
        out.append(Finding(BY_ID["ER-005"], f"git history not checked: {scan.git_history}")) if scan.git_history != "not a git repository" else None

    classical = by_rule.get("CODE-001", [])
    if no_pq:
        v.kex, v.kex_safe = f"runtime without PQ ({no_pq[0].name} {no_pq[0].version})", False
    elif pq_ok:
        v.kex, v.kex_safe = f"PQ-capable runtime ({pq_ok[0].name} {pq_ok[0].version})".replace(" )", ")"), True
    else:
        v.kex = "no runtime versions found"
    if classical:
        algs: dict[str, int] = {}
        for h in classical:
            key = re.split(r"[ (]", h.what)[0]
            algs[key] = algs.get(key, 0) + 1
        top = ", ".join(f"{k} ×{n}" if n > 1 else k for k, n in sorted(algs.items(), key=lambda kv: -kv[1])[:4])
        where = "only in tests, " if all(h.test for h in classical) else ""
        v.identity, v.identity_safe = f"classical crypto {where}in {len({h.path for h in classical})} file(s) ({top})", False
    elif pq_code:
        v.identity, v.identity_safe = "post-quantum APIs only", True
    else:
        v.identity = "no public-key crypto calls found"
    return _finish(scan, v, out)


# ---------------------------------------------------------------- cloud and HSM (phase 6)

def evaluate_cloud(scan, profile: str = "default") -> Evaluation:
    out: list[Finding] = []
    add = _adder(out, profile)
    v = Verdict()
    if scan.error:
        add(ERROR_RULES.get(scan.error, "ER-004"), scan.error_detail or scan.error)
        v.kex = v.identity = "not scanned"
        return _finish(scan, v, out)
    items = scan.items
    name = lambda i: f"{i.service} {i.where}/{i.name}"
    keys = [i for i in items if i.kind in ("key",) or (i.kind == "certificate" and i.provider == "pkcs11")]
    ckeys = [i for i in keys if i.category == C.CLASSICAL]
    pqkeys = [i for i in keys if i.category in (C.PQ, C.HYBRID)]
    certs = [i for i in items if i.kind == "certificate" and i.provider != "pkcs11"]
    policies = [i for i in items if i.kind == "tls-policy"]
    secrets = [i for i in items if i.kind == "secret"]
    if ckeys:
        add("CLD-001", f"{len(ckeys)} key(s): {_labels(ckeys)}. "
            + _list(ckeys, lambda i: f"{name(i)} ({i.label}{', ' + i.usage if i.usage else ''}{', ' + i.note if i.note else ''})", 6),
            _keys(ckeys, lambda i: f"{name(i)}: {i.label}"))
    if certs:
        add("CLD-002", f"{len(certs)} certificate(s): {_labels(certs)}. "
            + _list(certs, lambda i: f"{name(i)} ({i.label}{', until ' + i.not_after if i.not_after else ''}"
                    f"{', in use' if i.in_use else ', not in use' if i.in_use is False else ''})", 6),
            _keys(certs, lambda i: f"{name(i)}: {i.label}"))
    bad = [p for p in policies if p.legacy_tls or p.pq_policy is False]
    if bad:
        add("CLD-003", _list(bad, lambda p: f"{name(p)}: {p.label}" + (" (allows TLS 1.0/1.1)" if p.legacy_tls else "")
                             + (" (no ML-KEM)" if p.pq_policy is False else ""), 8), _keys(bad, name))
    if secrets:
        add("CLD-004", f"{len(secrets)} secret(s) that look like key material (values not read): "
            + _list(secrets, lambda s: f"{name(s)} ({s.label})", 8), _keys(secrets, name))
    good = pqkeys + [p for p in policies if p.pq_policy]
    if good:
        add("CLD-005", _list(good, lambda i: f"{name(i)} ({i.label})", 6))
    if scan.off:
        add("CLD-006", "Off: " + "; ".join(scan.off))
    if scan.denied:
        add("ER-005", f"{len(scan.denied)} call(s) failed (permissions, or the service isn't enabled): " + "; ".join(scan.denied[:4])
            + (" …" if len(scan.denied) > 4 else ""))
    v.kex = ("—" if scan.provider == "pkcs11" else f"{len(bad)} of {len(policies)} TLS policies without PQ" if bad else
             f"{len(policies)} TLS policies, all PQ" if policies else "no TLS policies found")
    v.kex_safe = None if not policies else not bad
    rows = ckeys + certs + pqkeys
    if rows:
        cls = [i for i in rows if i.category == C.CLASSICAL]
        v.identity = f"classical ({_labels(cls)})" if cls and not pqkeys else \
            f"mixed ({len(pqkeys)} post-quantum, {len(cls)} classical)" if cls else f"post-quantum ({_labels(pqkeys)})"
        v.identity_safe = not cls
    else:
        v.identity = "no asymmetric keys or certificates found"
    return _finish(scan, v, out)


# ---------------------------------------------------------------- signing (phase 6)

def evaluate_signing(scan, profile: str = "default") -> Evaluation:
    out: list[Finding] = []
    add = _adder(out, profile)
    v = Verdict(kex="—")
    if scan.error:
        add(ERROR_RULES.get(scan.error, "ER-004"), scan.error_detail or scan.error)
        v.identity = "not scanned"
        return _finish(scan, v, out)
    sigs = scan.signers
    cls = [s for s in sigs if s.category == C.CLASSICAL]
    pq = [s for s in sigs if s.category in (C.PQ, C.HYBRID)]
    signed = ("jar", "apk", "pe", "pdf", "smime", "cms", "sigstore")    # timestamped signatures outlive their certificate

    def desc(s):
        cn = x509.common_name(s.subject) if s.subject else ""
        when = (f", cert until {s.not_after}" if s.artifact in signed else
                f", expired {s.not_after}" if s.expired else f", until {s.not_after}") if s.not_after else ""
        bits = [s.label] + ([cn] if cn else []) + ([s.note] if s.note else [])
        where = "" if s.path == scan.root else f"{s.path}: "
        return f"{where}{', '.join(bits)}{when}"
    code = [s for s in cls if s.purpose in ("code", "container", "package")]
    docs = [s for s in cls if s.purpose in ("document", "email", "timestamp")]
    saml = [s for s in cls if s.purpose == "saml"]
    if code:
        add("SIG-001", f"{len(code)} signer(s): {_labels(code)}. " + _list(code, desc, 6), _keys(code, lambda s: f"{s.path}: {s.label} {s.subject or ''} {s.note or ''}".rstrip()))
    if docs:
        add("SIG-002", f"{len(docs)} signer(s): {_labels(docs)}. " + _list(docs, desc, 6), _keys(docs, lambda s: f"{s.path}: {s.label} {s.subject or ''} {s.note or ''}".rstrip()))
    if saml:
        add("SIG-003", f"{len(saml)} certificate(s): {_labels(saml)}. " + _list(saml, desc, 6), _keys(saml, lambda s: f"{s.path}: {s.label} {s.subject or ''} {s.note or ''}".rstrip()))
    if pq:
        add("SIG-004", _list(pq, desc, 6))
    noted = [n for n in scan.notes if "could not" in n or "no package repository" in n]
    if noted:
        add("ER-005", "; ".join(noted[:5]))
    if sigs:
        v.identity = f"classical ({_labels(cls)})" if cls and not pq else \
            f"mixed ({len(pq)} post-quantum, {len(cls)} classical)" if cls else f"post-quantum ({_labels(pq)})"
        v.identity_safe = not cls
    else:
        v.identity = "no signatures or signing keys found"
    return _finish(scan, v, out)
