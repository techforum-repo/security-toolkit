"""SARIF 2.1.0 for GitHub code scanning (and other SARIF viewers).

Code findings point at the file and line of each hit. Findings about servers, cloud accounts or
keys outside the repository have no line to point at: GitHub needs a file anyway, so they are
attached to `anchor` (the scan config, by default) and name the target in the message.
"""
from __future__ import annotations

import os

from . import __version__, rules

LEVEL = {"high": "error", "medium": "warning", "low": "note"}
SECURITY = {"high": "8.0", "medium": "5.5", "low": "3.0"}


def build(doc: dict, anchor: str = "pq-scan.conf", repo_root: str | None = None) -> dict:
    root = os.path.abspath(repo_root or os.getcwd())
    catalogue = {r.id: r for r in rules.RULES}
    used, results = {}, []

    def rel(path: str) -> str | None:
        p = os.path.abspath(path)
        return os.path.relpath(p, root).replace(os.sep, "/") if p.startswith(root + os.sep) else None

    for r in doc.get("results", []):
        target, sc = r.get("target", "?"), r.get("scan") or {}
        for f in r.get("findings", []):
            if f["severity"] not in LEVEL:
                continue                               # info and pass are not alerts
            used[f["id"]] = catalogue.get(f["id"])
            locs = []
            if r.get("kind") == "code":
                code_root = sc.get("root", "")
                for h in sc.get("hits") or []:
                    if h.get("rule") == f["id"]:
                        uri = rel(os.path.join(code_root, h["path"]))
                        if uri:
                            locs.append((uri, h.get("line") or 1, h.get("what", "")))
            if not locs:
                locs = [(anchor, 1, "")]
            for uri, line, what in locs[:200]:
                msg = f"{f['title']}: {what or f['detail']}" if what else f"{target}: {f['title']}. {f['detail']}"
                results.append({
                    "ruleId": f["id"], "level": LEVEL[f["severity"]],
                    "message": {"text": msg[:2000]},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": max(1, int(line))}}}],
                    "partialFingerprints": {"pqscan/v1": f"{f['id']}|{target}|{uri}|{what or ''}"},
                })
    driver_rules = []
    for rid, rule in sorted(used.items()):
        if not rule:
            continue
        driver_rules.append({"id": rid, "name": rid.replace("-", ""), "shortDescription": {"text": rule.title},
                             "fullDescription": {"text": rule.why},
                             "help": {"text": f"{rule.why}\n\nFix: {rule.fix}", "markdown": f"{rule.why}\n\n**Fix:** {rule.fix}"},
                             "defaultConfiguration": {"level": LEVEL.get(rule.severity, "note")},
                             "properties": {"tags": ["security", "cryptography", "post-quantum"],
                                            "security-severity": SECURITY.get(rule.severity, "1.0")}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "pq-scan", "version": __version__,
                                          "rules": driver_rules}},
                      "results": results}]}
