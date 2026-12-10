"""CycloneDX 1.6 CBOM (cryptography bill of materials) from a pq-scan result document.

Every algorithm pq-scan saw becomes one `cryptographic-asset` component, with each place it was
seen listed as an occurrence. TLS endpoints also give a protocol component and a component for
the leaf certificate. Needs the scan data in the document (pq-scan adds it for this format).
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

from . import __version__

# label pattern -> (name template, primitive, NIST quantum security level). Level 0 = classical.
ALGOS = [
    (r"\bX25519MLKEM768\b|mlkem768x25519", "X25519MLKEM768", "kem", 3),
    (r"SecP256r1MLKEM768", "SecP256r1MLKEM768", "kem", 3),
    (r"SecP384r1MLKEM1024", "SecP384r1MLKEM1024", "kem", 5),
    (r"sntrup761x25519", "sntrup761x25519", "kem", None),             # quantum-safe, but not a NIST algorithm
    (r"ML-?KEM-?(512|768|1024)", "ML-KEM-{0}", "kem", {"512": 1, "768": 3, "1024": 5}),
    (r"ML-?DSA-?(44|65|87)", "ML-DSA-{0}", "signature", {"44": 2, "65": 3, "87": 5}),
    (r"SLH-?DSA-?([A-Z0-9]+-)?(128|192|256)\w*", "SLH-DSA-{1}", "signature", {"128": 1, "192": 3, "256": 5}),
    (r"\bRSA(?:/DSA)? key of (\d{3,5}) bits", "RSA-{0}", "signature", 0),      # code hits
    (r"\bRSA[ -]?(\d{3,5})\b", "RSA-{0}", "signature", 0),
    (r"\b(?:ECDSA|EC)[ -]?(P-256|P-384|P-521|secp256k1|brainpool\w+)", "ECDSA-{0}", "signature", 0),
    (r"\bEd25519\b", "Ed25519", "signature", 0),
    (r"\bEd448\b", "Ed448", "signature", 0),
    (r"\bDSA[ -]?(\d{3,4})\b", "DSA-{0}", "signature", 0),
    (r"\bX25519\b|curve25519-sha256", "X25519", "key-agree", 0),
    (r"\bX448\b", "X448", "key-agree", 0),
    (r"\b(?:secp256r1|prime256v1|ecdh-sha2-nistp256)\b", "ECDH-P-256", "key-agree", 0),
    (r"\b(?:secp384r1|ecdh-sha2-nistp384)\b", "ECDH-P-384", "key-agree", 0),
    (r"\b(?:secp521r1|ecdh-sha2-nistp521)\b", "ECDH-P-521", "key-agree", 0),
    (r"\bffdhe(\d{4})\b", "FFDH-{0}", "key-agree", 0),
    (r"diffie-hellman-group(1|14|15|16|17|18)\b", "FFDH-{0}", "key-agree", 0),
]
CURVE = {"P-256": "secp256r1", "P-384": "secp384r1", "P-521": "secp521r1"}


def algorithm(text: str) -> dict | None:
    """Normalise a label ("RSA 2048", "ECDSA P-256", "X25519MLKEM768", "ML-DSA-65") to a CBOM algorithm."""
    for pat, tmpl, prim, level in ALGOS:
        m = re.search(pat, text or "", re.I)
        if not m:
            continue
        groups = [g for g in m.groups() if g] if m.groups() else []
        if "SLH" in tmpl:
            groups = [m.group(1) or "", m.group(2)]
        if tmpl == "FFDH-{0}" and "group" in m.group(0):
            groups = [{"1": "768", "14": "2048", "15": "3072", "16": "4096", "17": "6144", "18": "8192"}[groups[0]]]
        name = tmpl.format(*groups) if groups else tmpl
        lvl = level.get(groups[-1], 0) if isinstance(level, dict) else level
        a = {"name": name, "primitive": prim, "level": lvl}
        if name.startswith("ECDSA-") and groups:
            a["curve"] = CURVE.get(groups[0], groups[0])
        m2 = re.search(r"(\d{3,5})$", name)
        if name.startswith(("RSA", "DSA")) and m2:
            a["size"] = int(m2.group(1))
        return a
    return None


def _where(d: dict) -> str:
    for k in ("path", "source", "name", "kid", "where"):
        if d.get(k):
            return str(d[k]) + (f" ({d['where']})" if k == "name" and d.get("where") else "")
    return ""


def _walk(node, out: list, depth=0):
    """dicts carrying an algorithm label (keys, certificates, signers, cloud items, SSH keys, JWKs)."""
    if depth > 6:
        return
    if isinstance(node, dict):
        if isinstance(node.get("label"), str) and algorithm(node["label"]):
            out.append(node)
        for v in node.values():
            if isinstance(v, (dict, list)):
                _walk(v, out, depth + 1)
    elif isinstance(node, list):
        for v in node:
            _walk(v, out, depth + 1)


def _cert_label(c: dict) -> str:
    alg = c.get("key_alg", "")
    if "rsa" in alg.lower():
        return f"RSA {c.get('key_bits')}"
    if "ec" in alg.lower() and c.get("curve"):
        return f"ECDSA {c['curve']}"
    return alg


def build(doc: dict) -> dict:
    algos: dict[str, dict] = {}
    others: list[dict] = []

    def seen(label: str, target: str, where: str, context: str):
        a = algorithm(label)
        if not a:
            return None
        ref = "crypto/algorithm/" + a["name"].lower()
        entry = algos.setdefault(ref, {"algo": a, "occ": []})
        loc = f"{target}" + (f" · {where}" if where and where != target else "") + (f" · {context}" if context else "")
        if loc not in entry["occ"]:
            entry["occ"].append(loc)
        return ref

    for r in doc.get("results", []):
        sc, target, kind = r.get("scan") or {}, r.get("target", "?"), r.get("kind", "tls")
        if r.get("error") or not sc:
            continue
        if kind == "tls":
            probes = sc.get("probes") or {}
            versions, suites = set(), set()
            for name, p in probes.items():
                if not isinstance(p, dict) or not p.get("ok"):
                    continue
                if p.get("group"):
                    seen(p["group"], target, "", "TLS key exchange" + (" (default)" if name == "default" else ""))
                if p.get("protocol"):
                    versions.add(p["protocol"].replace("TLSv", ""))
                if p.get("cipher"):
                    suites.add(p["cipher"])
            leaf = ((probes.get("default") or {}).get("certs") or [None])[0]
            if versions:
                others.append({"type": "cryptographic-asset", "bom-ref": f"crypto/protocol/{target}", "name": f"TLS {target}",
                               "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                                   "type": "tls", "version": ", ".join(sorted(versions)),
                                   "cipherSuites": [{"name": s} for s in sorted(suites)]}}})
            if leaf:
                key_ref = seen(_cert_label(leaf), target, "", "certificate key")
                others.append({"type": "cryptographic-asset", "bom-ref": f"crypto/certificate/{target}",
                               "name": leaf.get("subject", target),
                               "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                                   "subjectName": leaf.get("subject", ""), "issuerName": leaf.get("issuer", ""),
                                   "notValidAfter": leaf.get("not_after", ""), "certificateFormat": "X.509",
                                   **({"subjectPublicKeyRef": key_ref} if key_ref else {})}},
                               "properties": [{"name": "pq-scan:signatureAlgorithm", "value": leaf.get("sig_alg", "")}]})
        if kind == "ssh":
            for k in sc.get("kex") or []:
                seen(k, target, "", "SSH key exchange")
        if kind == "ssh-local":
            for k in sc.get("effective_kex") or []:
                seen(k, target, "", "ssh client key exchange")
        if kind == "code":
            for h in sc.get("hits") or []:
                seen(h.get("what", ""), target, f"{h.get('path')}:{h.get('line')}", h.get("rule", ""))
        found: list = []
        _walk({k: v for k, v in sc.items() if k not in ("probes",)}, found)
        for d in found:
            seen(d["label"], target, _where(d), d.get("what") or d.get("kind") or d.get("role") or "")

    comps = []
    for ref, e in sorted(algos.items()):
        a = e["algo"]
        props = {"primitive": a["primitive"], **({"nistQuantumSecurityLevel": a["level"]} if a["level"] is not None else {}),
                 "cryptoFunctions": ["encapsulate", "decapsulate"] if a["primitive"] == "kem" else
                 ["keygen", "sign", "verify"] if a["primitive"] == "signature" else ["keygen"]}
        if a.get("curve"):
            props["curve"] = a["curve"]
        if a.get("size"):
            props["parameterSetIdentifier"] = str(a["size"])
        comps.append({"type": "cryptographic-asset", "bom-ref": ref, "name": a["name"],
                      "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                      "evidence": {"occurrences": [{"location": o} for o in e["occ"]]},
                      "properties": [{"name": "pq-scan:quantumSafe", "value": "false" if a["level"] == 0 else "true"}]})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "tools": {"components": [{"type": "application", "name": "pq-scan", "version": __version__}]},
                     "properties": [{"name": "pq-scan:targets", "value": str(len(doc.get("results", [])))}]},
        "components": comps + others,
    }
