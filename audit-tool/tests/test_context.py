"""Regression tests for context-aware scanning added after the solmate run.

A scanner that reports `tx.origin` inside a NatSpec comment, or an `ecrecover`
that IS guarded, is worse than useless: it burns reviewer time and destroys trust
in the report. These three properties are the ones that actually move precision.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import audit  # noqa: E402


def test_comment_mentions_do_not_fire():
    src = "// sets tx.origin to the pranked address\ncontract A {}\n"
    assert audit.scan("a.sol", src) == []


def test_block_comment_spanning_lines_does_not_fire():
    src = "/*\n  tx.origin is dangerous\n*/\ncontract A {}\n"
    assert audit.scan("a.sol", src) == []


def test_real_tx_origin_still_fires():
    src = "contract A { function f() public { require(tx.origin == owner); } }\n"
    rules = [f["rule"] for f in audit.scan("a.sol", src)]
    assert "SOL-001" in rules


def test_guarded_ecrecover_is_suppressed():
    src = (
        "function permit(bytes32 digest) public {\n"
        "    address recoveredAddress = ecrecover(digest, v, r, s);\n"
        "    require(recoveredAddress != address(0) && recoveredAddress == owner, \"X\");\n"
        "}\n"
    )
    assert [f for f in audit.scan("a.sol", src) if f["rule"] == "SOL-009"] == []


def test_unguarded_ecrecover_fires():
    src = "function f(bytes32 h) public { address s = ecrecover(h, v, r, ss); balances[s] += 1; }\n"
    assert [f for f in audit.scan("a.sol", src) if f["rule"] == "SOL-009"]


def test_directory_expansion_is_recursive_and_skips_lib(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.sol").write_text("contract A {}\n")
    (tmp_path / "src" / "lib").mkdir()
    (tmp_path / "src" / "lib" / "Dep.sol").write_text("contract D {}\n")
    got = [os.path.basename(p) for p in audit.expand([str(tmp_path / "src")])]
    assert got == ["A.sol"]
