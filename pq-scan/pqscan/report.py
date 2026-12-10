"""Output: text (default), json, markdown, cbom (CycloneDX 1.6) and sarif (GitHub code scanning).

Every format is rendered from the JSON document (to_doc), so a saved JSON result can be
re-rendered later (`--from-json`) and the UI downloads the same reports as the CLI writes.
"""
from __future__ import annotations

import json
import textwrap

from . import __version__
from .rules import SEVERITIES

FORMATS = ("text", "json", "markdown", "cbom", "sarif")
NEEDS_SCAN = ("cbom", "sarif")         # built from the scan data, not only the findings
ACTION = ("high", "medium", "low")
ICON = {"high": "🔴", "medium": "🟠", "low": "🟡", "info": "🔵", "pass": "🟢", "none": "⚪", "not scanned": "⚫"}
# How the "Worst" line reads in the text report: the two "nothing to fix" values say so.
WORST_TEXT = {"pass": "pass (nothing to fix, something done right)", "none": "none (nothing to fix, facts only)"}


def to_doc(evals, meta: dict | None = None, include_raw: bool = False) -> dict:
    results = [e.to_dict(include_scan=include_raw) for e in evals]
    return {"tool": "pq-scan", "version": __version__, **(meta or {}),
            "summary": summary(results), "results": results}


def summary(results: list[dict]) -> dict:
    out = {"targets": len(results), **{s: 0 for s in SEVERITIES}}
    for r in results:
        for f in r["findings"]:
            out[f["severity"]] += 1
    return out


def render(evals, fmt: str = "text", meta: dict | None = None, include_raw: bool = False) -> str:
    return render_doc(to_doc(evals, meta, include_raw), fmt)


def render_doc(doc: dict, fmt: str = "text") -> str:
    if fmt == "cbom":
        from . import cbom
        return json.dumps(cbom.build(doc), indent=2, default=str) + "\n"
    if fmt == "sarif":
        from . import sarif
        return json.dumps(sarif.build(doc, doc.get("config") or "pq-scan.conf"), indent=2, default=str) + "\n"
    if fmt == "json":
        return json.dumps(doc, indent=2, default=str) + "\n"
    if fmt == "markdown":
        return _markdown(doc)
    return _text(doc)


def compare(doc: dict, old: dict) -> dict:
    """What changed since an earlier result: findings that are new, findings that are gone."""
    key = lambda r, f: (r["target"], f["id"])
    before = {key(r, f): f for r in old.get("results", []) for f in r.get("findings", []) if f["severity"] in ACTION}
    now = {key(r, f): f for r in doc.get("results", []) for f in r.get("findings", []) if f["severity"] in ACTION}
    old_targets = {r["target"] for r in old.get("results", [])}
    item = lambda k, f: {"target": k[0], "id": f["id"], "severity": f["severity"], "title": f["title"]}
    changes = {"since": old.get("scanned_at", "?"),
               "new": [item(k, f) for k, f in now.items() if k not in before and k[0] in old_targets],
               "resolved": [item(k, f) for k, f in before.items() if k not in now
                            and k[0] in {r["target"] for r in doc.get("results", [])}],
               "new_targets": sorted({r["target"] for r in doc.get("results", [])} - old_targets)}
    doc["changes"] = changes
    return changes


def _changes_lines(doc: dict, md: bool) -> list[str]:
    c = doc.get("changes")
    if not c:
        return []
    head = f"Changes since {c['since']}"
    out = [f"## {head}" if md else head, ""]
    if not (c["new"] or c["resolved"] or c["new_targets"]):
        return out + ["No change in findings.", ""]
    for label, rows in (("New", c["new"]), ("Resolved", c["resolved"])):
        for x in rows:
            out.append(f"{'- ' if md else '  '}{label}: {x['severity']} {x['id']} {x['title']} ({x['target']})")
    if c["new_targets"]:
        out.append(f"{'- ' if md else '  '}Not in the earlier run: {', '.join(c['new_targets'])}")
    return out + [""]


def _header(doc: dict) -> str:
    return (f"pq-scan {doc.get('version', __version__)} · {doc.get('openssl', '?')} · "
            f"profile {doc.get('profile', 'default')} · {doc.get('scanned_at', '')}")


def _counts_line(doc: dict) -> str:
    s = doc["summary"]
    return ", ".join(f"{k} {s.get(k, 0)}" for k in SEVERITIES)


def _text(doc: dict) -> str:
    w = 96
    lines = [_header(doc), ""] + _changes_lines(doc, False)
    for r in doc["results"]:
        v = r["verdict"]
        if r.get("error"):
            lines += [r["target"], "  Not scanned", ""]
        elif r.get("kind", "tls") in ("dns", "jwks", "oidc", "files", "truststores", "gpg", "k8s", "image", "signing", "saml", "pkcs11"):
            label = {"dns": "DNSSEC keys:  ", "jwks": "Signing keys: ", "oidc": "Signing keys: ", "pkcs11": "Keys, certs:  ",
                     "signing": "Signers:      ", "saml": "Certificates: "}.get(r["kind"], "Found:        ")
            lines += [r["target"], f"  {label}{v['identity']}", f"  Worst:        {WORST_TEXT.get(v['worst'], v['worst'])}", ""]
        else:
            ident = {"ssh": "Host keys:   ", "ssh-local": "Keys:        ", "code": "Crypto calls:",
                     "aws": "Keys, certs: ", "azure": "Keys, certs: ", "gcp": "Keys, certs: ", "pkcs11": "Keys, certs: "}.get(r.get("kind"), "Identity:    ")
            lines += [r["target"],
                      f"  {'Runtime:     ' if r.get('kind') == 'code' else 'TLS policies:' if r.get('kind') in ('aws', 'azure', 'gcp', 'pkcs11') else 'Key exchange:'} {v['kex']}",
                      f"  {ident} {v['identity']}",
                      f"  Worst:        {WORST_TEXT.get(v['worst'], v['worst'])}", ""]
        for f in r["findings"]:
            lines.append(f"  {f['severity'].upper():<7}{f['id']:<9}{f['title']}")
            if f["detail"]:
                lines += textwrap.wrap(f["detail"], w, initial_indent=" " * 16, subsequent_indent=" " * 16)
            if f["severity"] in ACTION:
                lines += textwrap.wrap("Fix: " + f["fix"], w, initial_indent=" " * 16, subsequent_indent=" " * 21)
        lines.append("")
    lines.append(f"{doc['summary']['targets']} target(s): " + _counts_line(doc))
    lines.append("Details for every rule: python3 pq_scan.py --list-rules")
    return "\n".join(lines) + "\n"


def _md_cell(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _markdown(doc: dict) -> str:
    lines = ["# Post-quantum readiness scan", "", f"_{_header(doc)}_", "",
             "| Target | Key exchange | Identity | Worst |", "|---|---|---|---|"]
    for r in doc["results"]:
        v = r["verdict"]
        lines.append(f"| {_md_cell(r['target'])} | {_md_cell(v['kex'])} | {_md_cell(v['identity'])} | "
                     f"{ICON.get(v['worst'], '')} {v['worst']} |")
    lines += ["", "Findings: " + _counts_line(doc), ""] + _changes_lines(doc, True)
    for r in doc["results"]:
        lines += [f"## {r['target']}", ""]
        for f in r["findings"]:
            lines.append(f"- {ICON[f['severity']]} **{f['id']} · {f['title']}** ({f['severity']})")
            if f["detail"]:
                lines.append(f"  - Seen: {f['detail']}")
            if f["severity"] in ACTION:
                lines.append(f"  - Why: {f['why']}")
                lines.append(f"  - Fix: {f['fix']}")
        lines.append("")
    return "\n".join(lines)
