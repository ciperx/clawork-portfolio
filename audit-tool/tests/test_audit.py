import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import audit

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BAD = os.path.join(HERE, "fixtures", "bad.sol")
GOOD = os.path.join(HERE, "fixtures", "good.sol")
PROXY = os.path.join(HERE, "fixtures", "proxy.sol")
PROXY_FIXED = os.path.join(HERE, "fixtures", "proxy-fixed.sol")
EC_BAD = os.path.join(HERE, "fixtures", "ec-bad.sol")

def read(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()

class DetectorTests(unittest.TestCase):
    def test_bad_fixture_trips_high_rules(self):
        found = audit.scan(BAD, read(BAD))
        rules = {f["rule"] for f in found}
        for rid in ("SOL-001", "SOL-002", "SOL-003"):
            self.assertIn(rid, rules)

    def test_good_fixture_is_clean_of_high_rules(self):
        found = audit.scan(GOOD, read(GOOD))
        self.assertEqual([f for f in found if f["severity"] == "High"], [])

    def test_line_numbers_point_at_the_match(self):
        found = [f for f in audit.scan(BAD, read(BAD)) if f["rule"] == "SOL-003"]
        self.assertEqual(len(found), 1)
        self.assertIn("selfdestruct", found[0]["snippet"])

    def test_pragma_below_080_is_flagged(self):
        rules = {f["rule"] for f in audit.scan(BAD, read(BAD))}
        self.assertIn("SOL-007", rules)

    def test_sarif_shape(self):
        import json
        doc = json.loads(audit.to_sarif(audit.scan(BAD, read(BAD))))
        self.assertEqual(doc["version"], "2.1.0")
        self.assertTrue(doc["runs"][0]["results"])

    def test_unprotected_initializer_is_high(self):
        found = audit.scan(PROXY, read(PROXY))
        high = [f for f in found if f["rule"] == "SOL-012"]
        self.assertEqual(len(high), 1)
        self.assertEqual(high[0]["severity"], "High")

    def test_guarded_initializer_stays_silent(self):
        rules = {f["rule"] for f in audit.scan(PROXY_FIXED, read(PROXY_FIXED))}
        self.assertNotIn("SOL-012", rules)

    def test_ecrecover_without_zero_check_flagged_but_guarded_one_is_not(self):
        bad = {f["rule"] for f in audit.scan(EC_BAD, read(EC_BAD))}
        self.assertIn("SOL-009", bad)
        guarded = {f["rule"] for f in audit.scan(PROXY, read(PROXY))}
        self.assertNotIn("SOL-009", guarded)

    def test_exit_code_high_means_one(self):
        self.assertEqual(audit.main([BAD, "--format", "json"]), 1)
        self.assertEqual(audit.main([GOOD, "--format", "json"]), 0)

if __name__ == "__main__":
    unittest.main()
