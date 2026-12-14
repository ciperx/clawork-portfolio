# Sample engagement: static scan of solmate @ 89365b8

Reproducible output of `audit-tool` against a real third-party Solidity codebase.
Purpose of this sample is not to claim vulnerabilities in solmate — it is to show the
tool, the numbers, and the false-positive work that happened while producing them.

## Target

- Repo: `transmissions11/solmate`, commit `89365b8` (shallow clone)
- Input: `src/` — 59 `.sol` files, private libs skipped (`lib`, `node_modules`, `cache`, `out`)
- Command: `python3 audit-tool/audit.py solmate/src --format json`

## Result progression (the interesting part)

| Run | Findings | High | Medium | What changed |
|---|---|---|---|---|
| 1 | 57 | 2 | 1 | directory passed as-is — actually crashed with `IsADirectoryError` |
| 2 | 55 | 0 | 1 | added recursive directory expansion + comment stripping |
| 3 | 54 | 0 | 0 | widened ecrecover guard window 240 -> 1200 chars |

The two "High" hits in run 1 were `tx.origin` **inside NatSpec comments** in
`src/test/utils/Hevm.sol`. Reporting those would have been embarrassing: the fix was to
blank out `//` and `/* */` spans while preserving byte offsets, so line numbers stay valid.

The single "Medium" in run 2 was `ecrecover` in `src/tokens/ERC20.sol:130`. Solmate *does*
guard it — `require(recoveredAddress != address(0) && recoveredAddress == owner, ...)` —
but the guard sits ~600 characters below the call, outside the original 240-char lookahead.
Widening the window to 1200 chars removed the false positive without hiding genuine ones
(`tests/test_context.py` locks both directions in).

## Final finding mix

| Rule | Count |
|---|---|
| SOL-008 | 11 |
| SOL-010 | 43 |

All 54 remaining findings are `Low` triage hints, not defects:

- **SOL-010 (43)** — inline assembly present in 13 files; each needs a human read.
- **SOL-008 (11)** — `approve()` surfaced to users; the race window is a design note, not a bug.

## Test suite

`python3 -m pytest -q tests` -> **15 passed** (9 original + 6 context regressions:
comment spans, real `tx.origin` still fires, guarded/unguarded `ecrecover`, recursive
expansion skipping `lib/`).

## Honest limitations

Regex matching, not dataflow analysis. No SMT, no taint tracking, no cross-contract
reasoning. It finds patterns a reviewer should look at; it does not prove exploitability.
Every finding must be confirmed by hand before it goes anywhere near a report.

Full machine output: `samples/solmate-scan.json`.
