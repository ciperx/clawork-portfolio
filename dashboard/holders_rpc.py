#!/usr/bin/env python3
"""Holder dashboard without any third-party indexer: aggregate ERC-20 Transfer logs over RPC.

  python3 holders_rpc.py --token 0x90c8... --blocks 200000 --top 25 --out report.html
  python3 holders_rpc.py --token 0x90c8... --blocks 50000 --json

The result covers the requested block window (honest about it in the output) and needs no API key.
"""
from __future__ import annotations

import argparse
import json
import urllib.request
from datetime import datetime, timezone

RPCS = ["https://base.drpc.org", "https://base-rpc.publicnode.com", "https://base.gateway.tenderly.co"]
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
ZERO = "0x0000000000000000000000000000000000000000"


def rpc(method: str, params: list, rpc_url: str | None = None):
    last = None
    for url in ([rpc_url] if rpc_url else RPCS):
        try:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json",
                                                                 "User-Agent": "holder-dashboard/1.1"})
            with urllib.request.urlopen(req, timeout=40) as r:
                data = json.loads(r.read().decode())
            if "error" in data:
                last = data["error"]
                continue
            return data["result"]
        except Exception as e:
            last = repr(e)
    raise SystemExit(f"rpc {method} failed: {last}")


def scan(token: str, blocks: int, chunk: int = 5000, rpc_url=None) -> tuple[dict, int, int]:
    head = int(rpc("eth_blockNumber", [], rpc_url), 16)
    start = max(0, head - blocks)
    bal: dict[str, int] = {}
    txs = 0
    b = start
    while b <= head:
        end = min(b + chunk - 1, head)
        logs = rpc("eth_getLogs", [{
            "address": token, "fromBlock": hex(b), "toBlock": hex(end),
            "topics": [TRANSFER],
        }], rpc_url) or []
        for lg in logs:
            topics = lg.get("topics") or []
            if len(topics) < 3:
                continue
            frm = "0x" + topics[1][-40:]
            to = "0x" + topics[2][-40:]
            val = int(lg.get("data") or "0x0", 16)
            if frm != ZERO:
                bal[frm] = bal.get(frm, 0) - val
            if to != ZERO:
                bal[to] = bal.get(to, 0) + val
            txs += 1
        b = end + 1
    return {k: v for k, v in bal.items() if v > 0}, head, txs


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--token", required=True)
    ap.add_argument("--blocks", type=int, default=100000)
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--decimals", type=int, default=18)
    ap.add_argument("--rpc", default=None)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", default="-")
    ns = ap.parse_args(argv)

    bal, head, txs = scan(ns.token, ns.blocks, rpc_url=ns.rpc)
    total = sum(bal.values())
    ranked = sorted(bal.items(), key=lambda kv: kv[1], reverse=True)[: ns.top]
    rows = [{"rank": i, "address": a, "amount": v / 10 ** ns.decimals,
             "share_pct": (v / total * 100) if total else None}
            for i, (a, v) in enumerate(ranked, 1)]

    if ns.json:
        print(json.dumps({"token": ns.token, "window_blocks": ns.blocks, "head": head,
                          "transfers": txs, "holders_in_window": len(bal),
                          "top": rows, "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds")},
                         indent=2))
        return

    tr = "\n".join(
        f"<tr><td>{r['rank']}</td><td><code>{r['address']}</code></td>"
        f"<td>{r['amount']:,.4f}</td><td>{(r['share_pct'] or 0):.2f}%</td></tr>" for r in rows)
    html = f"""<!doctype html><html><head><meta charset="utf-8"><title>holders {ns.token[:10]}</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;margin:32px;background:#0b0d10;color:#e6edf3}}
table{{border-collapse:collapse;width:100%}}th,td{{padding:8px 10px;border-bottom:1px solid #232830;text-align:left}}
th{{color:#8b98a5}}code{{color:#7ee787}}</style></head><body>
<h1>ERC-20 holder snapshot</h1>
<p><code>{ns.token}</code> · window {ns.blocks:,} blocks · head {head:,} · {txs:,} transfers ·
{len(bal):,} addresses with positive flow · fetched {datetime.now(timezone.utc).isoformat(timespec='seconds')}</p>
<p>Ranking is computed from Transfer logs in that window only; balances moved in older blocks are not included.</p>
<table><thead><tr><th>#</th><th>address</th><th>net amount</th><th>share</th></tr></thead><tbody>{tr}</tbody></table>
</body></html>"""
    if ns.out == "-":
        print(html)
    else:
        open(ns.out, "w").write(html)
        print(f"wrote {ns.out}: {len(rows)} rows, {txs} transfers, {len(bal)} addresses")


if __name__ == "__main__":
    main()
