#!/usr/bin/env python3
"""Token holder dashboard: pull holders from Blockscout v2 and render a static HTML report.

Usage:
  python3 holders.py --token 0x90c8889f428F9Ebb77BB8f15CAD3a50a9aC680df --chain base --out report.html
  python3 holders.py --token ... --json            # machine readable

No API key required. Works for any Blockscout-indexed chain (base, eth, optimism, gnosis, arbitrum).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BASES = {
    "base": "https://base.blockscout.com",
    "eth": "https://eth.blockscout.com",
    "optimism": "https://optimism.blockscout.com",
    "arbitrum": "https://arbitrum.blockscout.com",
    "gnosis": "https://gnosis.blockscout.com",
}
UA = {"User-Agent": "holder-dashboard/1.0", "Accept": "application/json"}


def get(url: str, timeout: int = 30) -> dict:
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raise SystemExit(f"HTTP {e.code} for {url}: {e.read()[:200].decode(errors='replace')}")
    except Exception as e:  # network / json
        raise SystemExit(f"failed {url}: {e!r}")


def fetch_token(chain: str, token: str) -> dict:
    base = BASES.get(chain)
    if not base:
        raise SystemExit(f"unknown chain {chain!r}; choose from {', '.join(BASES)}")
    return get(f"{base}/api/v2/tokens/{token}")


def fetch_holders(chain: str, token: str, limit: int = 100) -> list[dict]:
    """Follow next_page_params until `limit` holders are collected."""
    base = BASES[chain]
    out: list[dict] = []
    url = f"{base}/api/v2/tokens/{token}/holders"
    while url and len(out) < limit:
        page = get(url)
        items = page.get("items") or []
        out.extend(items)
        nxt = page.get("next_page_params")
        if not nxt:
            break
        qs = urllib.parse.urlencode(nxt)
        url = f"{base}/api/v2/tokens/{token}/holders?{qs}"
    return out[:limit]


def fmt_amount(item: dict, decimals: int) -> float:
    raw = (item.get("value") or "0")
    try:
        return int(raw) / (10 ** decimals)
    except ValueError:
        return 0.0


def analyse(token: dict, holders: list[dict]) -> dict:
    decimals = int(token.get("decimals") or 18)
    supply = float(token.get("total_supply") or 0) / (10 ** decimals) if token.get("total_supply") else None
    rows = []
    for i, h in enumerate(holders, 1):
        h_ = h.get("holder") or {}
        addr = h_.get("hash") or h_.get("address", {}).get("hash") or "?"
        amt = fmt_amount(h, decimals)
        rows.append({"rank": i, "address": addr, "amount": amt,
                     "share_pct": (amt / supply * 100) if supply else None,
                     "is_contract": bool(h_.get("is_contract")),
                     "name": h_.get("name")})
    top10 = sum(r["amount"] for r in rows[:10])
    return {
        "token": {"address": token.get("address"), "name": token.get("name"), "symbol": token.get("symbol"),
                  "decimals": decimals, "holders_count": token.get("holders_count"),
                  "total_supply": supply},
        "rows": rows,
        "concentration": {"top1_pct": rows[0]["share_pct"] if rows else None,
                          "top10_pct": (top10 / supply * 100) if supply and rows else None,
                          "gini_proxy": None},
        "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


HTML = """<!doctype html><html><head><meta charset="utf-8"><title>{sym} holders</title>
<style>
body{{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;margin:32px;background:#0b0d10;color:#e6edf3}}
h1{{font-size:20px}}table{{border-collapse:collapse;width:100%;margin-top:16px}}
th,td{{padding:8px 10px;border-bottom:1px solid #232830;text-align:left;font-variant-numeric:tabular-nums}}
th{{color:#8b98a5;font-weight:600}}code{{color:#7ee787}}
.k{{display:inline-block;margin-right:24px}}.k b{{color:#79c0ff}}
</style></head><body>
<h1>{name} ({sym}) holder dashboard</h1>
<div><span class="k">holders <b>{holders}</b></span><span class="k">supply <b>{supply}</b></span>
<span class="k">top-1 <b>{top1}</b></span><span class="k">top-10 <b>{top10}</b></span></div>
<p><code>{addr}</code> · fetched {ts}</p>
<table><thead><tr><th>#</th><th>address</th><th>balance</th><th>share</th><th>type</th></tr></thead><tbody>
{rows}
</tbody></table></body></html>"""


def render(a: dict) -> str:
    t = a["token"]
    def fmt(x):
        return f"{x:,.4f}" if x is not None else "—"
    body = "\n".join(
        f"<tr><td>{r['rank']}</td><td><code>{r['address']}</code></td><td>{fmt(r['amount'])}</td>"
        f"<td>{fmt(r['share_pct'])}%</td><td>{'contract' if r['is_contract'] else 'wallet'}</td></tr>"
        for r in a["rows"])
    c = a["concentration"]
    return HTML.format(name=t["name"] or "?", sym=t["symbol"] or "?", holders=t["holders_count"] or "—",
                       supply=fmt(t["total_supply"]), top1=fmt(c["top1_pct"]), top10=fmt(c["top10_pct"]),
                       addr=t["address"], ts=a["fetched_at"], rows=body)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--token", required=True)
    ap.add_argument("--chain", default="base", choices=sorted(BASES))
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--out", default="-")
    ap.add_argument("--json", action="store_true")
    ns = ap.parse_args(argv)

    token = fetch_token(ns.chain, ns.token)
    holders = fetch_holders(ns.chain, ns.token, ns.limit)
    if not holders:
        raise SystemExit("no holders returned (token not indexed on this chain?)")
    a = analyse(token, holders)
    text = json.dumps(a, indent=2) if ns.json else render(a)
    if ns.out == "-":
        print(text)
    else:
        open(ns.out, "w").write(text)
        print(f"wrote {ns.out} ({len(a['rows'])} holders)")


if __name__ == "__main__":
    main()
