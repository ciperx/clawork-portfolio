# solhint-lite — minimal Solidity security linter

Stdlib-only Python. No solc, no node, no network: it reads Solidity source and reports
findings as Markdown, JSON or SARIF.

    python3 audit.py contracts/*.sol                 # markdown table
    python3 audit.py fixtures/bad.sol --format sarif # SARIF 2.1.0 for CI

Exit code is 1 when any High finding exists, so it drops straight into CI.

## Rules
| ID | Severity | Detects |
|---|---|---|
| SOL-001 | High | `tx.origin` used for authorization |
| SOL-002 | High | `delegatecall` to caller-controlled target |
| SOL-003 | High | `selfdestruct` |
| SOL-004 | Medium | low-level `call` return not checked |
| SOL-005 | Medium | `block.timestamp` inside `keccak256` (weak randomness) |
| SOL-006 | Medium | external call before state update (reentrancy shape) |
| SOL-007 | Low | pragma < 0.8.0 |
| SOL-008 | Low | `approve()` race window |
| SOL-009 | Medium | `ecrecover` result with no zero-address check |
| SOL-010 | Low | inline `assembly` (needs manual review) |
| SOL-011 | Low | floating pragma `^` |
| SOL-012 | High | `initialize()` with no `initializer`/ownership guard (proxy takeover) |

## Why it exists
Every rule has a fixture that must trip it and a fixed fixture that must stay silent —
`python3 -m unittest discover -s tests` proves both directions for all 12 rules (9 tests),
so a detector that stops working — or starts crying wolf, like `ecrecover` under a
`!= address(0)` check — fails the build instead of shipping noise.
