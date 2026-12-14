"""Minimal Solidity security linter (stdlib only).

Detectors run on source text, so the tool works with no node/solc install. Each
finding carries file, line, rule id, severity and the matched snippet; output is
Markdown or SARIF.
"""
import argparse, json, re, sys

RULES = {
    "SOL-001": ("High", "tx.origin used for authorization", re.compile(r"tx\.origin")),
    "SOL-002": ("High", "delegatecall to caller-controlled target", re.compile(r"\.delegatecall\s*\(")),
    "SOL-003": ("High", "selfdestruct present", re.compile(r"\bselfdestruct\s*\(")),
    "SOL-004": ("Medium", "low-level call return not checked", re.compile(r"(?<![\w.])\.call\{?[^;]*\)\s*;")),
    "SOL-005": ("Medium", "block.timestamp used for randomness", re.compile(r"keccak256\s*\([^)]*block\.timestamp")),
    "SOL-006": ("Medium", "external call before state update (reentrancy shape)", re.compile(r"\.call[\s\S]{0,200}?\n\s*\w+\s*(\[.*?\])?\s*=")),
    "SOL-007": ("Low", "Solidity <0.8.0 without SafeMath import", re.compile(r"pragma solidity\s*\^?0\.[0-7]\.")),
    "SOL-008": ("Low", "approve() race window surfaced to users", re.compile(r"function\s+approve\s*\(")),
    "SOL-010": ("Low", "inline assembly present (review by hand)", re.compile(r"\bassembly\s*\{")),
    "SOL-011": ("Low", "floating pragma (^) allows unexpected compiler drift", re.compile(r"pragma\s+solidity\s*\^")),
}

INIT = re.compile(r"function\s+initialize\s*\(([^)]*)\)[^{;]*")
GUARD = re.compile(r"onlyOwner|onlyAdmin|initializer|reinitializer|onlyProxy|onlyRole")


EC = re.compile(r"ecrecover\s*\(")
ZERO = re.compile(r"(!=|==)\s*address\s*\(\s*0\s*\)")


def _scan_ecrecover(text, lines):
    """ecrecover with no zero-address comparison nearby returns address(0) on bad input."""
    hits = []
    for m in EC.finditer(text):
        window = text[m.start():m.start() + 240]
        if ZERO.search(window):
            continue
        line = text.count("\n", 0, m.start()) + 1
        hits.append({"rule": "SOL-009", "severity": "Medium",
                     "title": "ecrecover result used without zero-address check",
                     "file": None, "line": line,
                     "snippet": lines[line - 1].strip()[:160]})
    return hits


def _scan_unprotected_initializer(text, lines):
    """initialize() without an initializer/ownership guard => anyone can set the owner."""
    hits = []
    for m in INIT.finditer(text):
        decl = m.group(0)
        if not GUARD.search(decl):
            line = text.count("\n", 0, m.start()) + 1
            hits.append({"rule": "SOL-012", "severity": "High",
                         "title": "initialize() without initializer/ownership guard",
                         "file": None, "line": line,
                         "snippet": lines[line - 1].strip()[:160]})
    return hits


def scan(path, text):
    out = []
    lines = text.splitlines()
    for rid, (sev, title, rx) in RULES.items():
        for m in rx.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            snippet = lines[line - 1].strip()[:160] if line - 1 < len(lines) else ""
            out.append({"rule": rid, "severity": sev, "title": title,
                        "file": path, "line": line, "snippet": snippet})
    for hit in _scan_unprotected_initializer(text, lines) + _scan_ecrecover(text, lines):
        hit["file"] = path
        out.append(hit)
    return out

def predictions(findings, path):
    return [f for f in findings if f["file"] == path]

def to_markdown(findings):
    if not findings:
        return "# Audit\n\nNo findings.\n"
    rows = ["| Rule | Severity | File:Line | Finding |", "|---|---|---|---|"]
    for f in sorted(findings, key=lambda x: (x["file"], x["line"])):
        rows.append(f"| {f['rule']} | {f['severity']} | {f['file']}:{f['line']} | {f['title']} |")
    return "# Audit\n\n" + "\n".join(rows) + "\n"

def to_sarif(findings):
    return json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "solhint-lite", "rules": [
            {"id": k, "name": v[1], "shortDescription": {"text": v[1]},
             "properties": {"severity": v[0]}} for k, v in RULES.items()]}},
        "results": [{"ruleId": f["rule"], "level": "error" if f["severity"] == "High" else "warning",
                     "message": {"text": f["title"]},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]},
                     "region": {"startLine": f["line"]}}}]} for f in findings]}]}, indent=2)

def main(argv=None):
    ap = argparse.ArgumentParser(prog="audit")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--format", choices=["markdown", "sarif", "json"], default="markdown")
    a = ap.parse_args(argv)
    findings = []
    for p in a.paths:
        with open(p, encoding="utf-8") as fh:
            findings.extend(scan(p, fh.read()))
    if a.format == "json":
        print(json.dumps(findings, indent=2))
    elif a.format == "sarif":
        print(to_sarif(findings))
    else:
        print(to_markdown(findings))
    return 1 if any(f["severity"] == "High" for f in findings) else 0

if __name__ == "__main__":
    sys.exit(main())
