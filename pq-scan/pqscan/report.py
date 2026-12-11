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


class BaselineError(ValueError):
    pass


def check_baseline(old) -> None:
    """Raise BaselineError unless `old` looks like a pq-scan JSON result."""
    if not isinstance(old, dict) or not isinstance(old.get("results"), list) or "scanned_at" not in old:
        raise BaselineError("not a pq-scan JSON result (needs scanned_at and a results list)")
    for r in old["results"]:
        if not isinstance(r, dict) or "target" not in r or not isinstance(r.get("findings", []), list):
            raise BaselineError("not a pq-scan JSON result (a result has no target or findings)")
        for f in r.get("findings", []):
            if not isinstance(f, dict) or "id" not in f or "severity" not in f:
                raise BaselineError("not a pq-scan JSON result (a finding has no id or severity)")


def compare(doc: dict, old: dict) -> dict:
    """What changed since an earlier result: findings that are new, findings that are gone.

    A finding that lists its occurrences (`where`: a file, key or resource each) is compared one
    occurrence at a time, so a second private key under the same rule is new. Other findings are
    counted per target and rule, so a second occurrence of a rule counts as new. A baseline from a
    version that didn't record occurrences is compared per finding for that rule, as before.
    Findings on a target the baseline didn't have are new too (and the target is listed)."""
    check_baseline(old)

    def group(d):
        out = {}
        for r in d.get("results", []):
            for f in r.get("findings", []):
                if f["severity"] in ACTION:
                    out.setdefault((r["target"], f["id"]), []).append(f)
        return out

    def occurrences(fs, by_where):
        if not by_where:
            return [(f, None) for f in fs]
        return [(f, w) for f in fs for w in (f.get("where") or [None])]

    def minus(a, b):
        """Occurrences in `a` that `b` doesn't account for (a multiset difference on the key)."""
        left: dict = {}
        for _, w in b:
            left[w] = left.get(w, 0) + 1
        out = []
        for f, w in a:
            if left.get(w, 0):
                left[w] -= 1
            else:
                out.append((f, w))
        return out

    before, now = group(old), group(doc)

    def item(k, f, w):
        x = {"target": k[0], "id": f["id"], "severity": f["severity"], "title": f.get("title", "")}
        return {**x, "where": w} if w else x

    current = {r["target"] for r in doc.get("results", [])}
    failed = {r["target"] for r in doc.get("results", []) if r.get("error")}
    new, resolved = [], []
    for k in sorted(set(now) | set(before)):
        was, nowf = before.get(k, []), now.get(k, [])
        # per occurrence only when both sides recorded them (an older baseline didn't)
        by_where = all(f.get("where") for f in was + nowf) if was and nowf else True
        o_now, o_was = occurrences(nowf, by_where), occurrences(was, by_where)
        new += [item(k, f, w) for f, w in minus(o_now, o_was)]
        if k[0] in current and k[0] not in failed:      # a target that couldn't be scanned fixed nothing
            resolved += [item(k, f, w) for f, w in minus(o_was, o_now)]
    changes = {"since": old.get("scanned_at", "?"), "new": new, "resolved": resolved,
               "new_targets": sorted(current - {r["target"] for r in old.get("results", [])})}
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
            out.append(f"{'- ' if md else '  '}{label}: {x['severity']} {x['id']} {x['title']} ({x['target']})"
                       + (f": {x['where']}" if x.get("where") else ""))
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
