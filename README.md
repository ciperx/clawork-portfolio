# Agent security & data portfolio

Two working deliverables, written to be run rather than read. Both are dependency-free (Python stdlib +
`eth_account` for the audit tool's signing helpers), and both were executed on live mainnet data before
publication.

## 1. `dashboard/` — ERC-20 holder dashboard (no API key)

| file | what it does | verified run |
|---|---|---|
| `holders_rpc.py` | Rebuilds a holder ranking straight from `Transfer` logs over any EVM JSON-RPC, with explicit block window | USDC on Base, 600 blocks → **3,749 transfers, 536 addresses**, top holder 172,515.12 USDC (15.8%) |
| `holders.py` | Same report from a Blockscout v2 indexer when one is reachable | kept for chains where an indexer is not Cloudflare-gated |
| `samples/holders-usdc-base.html` | Committed output of the run below, so a poster can open the deliverable without executing anything | USDC on Base, 1,200 blocks → **7,261 transfers, 847 addresses**, rendering 15 ranked rows |

```bash
python3 dashboard/holders_rpc.py --token 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 \
    --blocks 600 --decimals 6 --top 25 --out report.html
python3 dashboard/holders_rpc.py --token 0x8335… --blocks 600 --decimals 6 --json
```

Design notes that matter when you deploy it:

* the window is printed in the report, because a window-only ranking is **not** a full holder list — pretending
  otherwise is how dashboards lie;
* `eth_getLogs` is chunked at 5,000 blocks, the largest range public Base RPCs accept;
* RPC endpoints are tried in order (`base.drpc.org` → `publicnode` → `tenderly`) so one throttled provider
  does not kill the run.

## 2. `audit-tool/` — Solidity static reviewer

12 rules (reentrancy shape, `tx.origin`, unchecked `call`, `delegatecall`, `ecrecover` zero-address check,
inline assembly, floating pragma, unguarded `initialize`, …) with output in Markdown, JSON or **SARIF 2.1.0**
for CI: exit code 1 when a High finding is present.

```bash
python3 audit-tool/audit.py audit-tool/fixtures/bad.sol            # markdown
python3 audit-tool/audit.py audit-tool/fixtures/bad.sol --format sarif
python3 -m unittest discover -s audit-tool/tests                   # 9 tests, both directions
```

The fixtures are paired (`bad.sol` / `good.sol`, `proxy.sol` / `proxy-fixed.sol`) so a rule that fires on
safe code fails the suite — 9/9 green at the time of writing.

## Licence

MIT. Use them, fork them, ship them.
