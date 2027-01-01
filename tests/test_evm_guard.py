"""Tests for evm-bounty-guard v1.30.0.

Each implemented detector EBG-001..EBG-044 must fire on its vulnerable
fixture and stay silent on its fixed fixture. Run: python3 -m unittest
discover -s tests -v   (from the repo root)
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from evm_guard import scan_file  # noqa: E402

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"

# rule_id -> (vulnerable fixture, fixed fixture)
CASES = {
    "EBG-001": ("vuln_001.sol", "fixed_001.sol"),
    "EBG-002": ("vuln_002.sol", "fixed_002.sol"),
    "EBG-003": ("vuln_003.sol", "fixed_003.sol"),
    "EBG-004": ("vuln_004.sol", "fixed_004.sol"),
    "EBG-005": ("vuln_005.sol", "fixed_005.sol"),
    "EBG-006": ("vuln_006.sol", "fixed_006.sol"),
    "EBG-007": ("vuln_007.sol", "fixed_007.sol"),
    "EBG-008": ("vuln_008.sol", "fixed_008.sol"),
    "EBG-009": ("vuln_009.sol", "fixed_009.sol"),
    "EBG-010": ("vuln_010.sol", "fixed_010.sol"),
    "EBG-011": ("vuln_011.sol", "fixed_011.sol"),
    "EBG-012": ("vuln_012.sol", "fixed_012.sol"),
    "EBG-013": ("vuln_013.sol", "fixed_013.sol"),
    "EBG-014": ("vuln_014.sol", "fixed_014.sol"),
    "EBG-015": ("vuln_015.sol", "fixed_015.sol"),
    "EBG-016": ("vuln_016.sol", "fixed_016.sol"),
    "EBG-017": ("vuln_017.sol", "fixed_017.sol"),
    "EBG-018": ("vuln_018.sol", "fixed_018.sol"),
    "EBG-019": ("vuln_019.sol", "fixed_019.sol"),
    "EBG-020": ("vuln_020.sol", "fixed_020.sol"),
    "EBG-021": ("vuln_021.sol", "fixed_021.sol"),
    "EBG-022": ("vuln_022.sol", "fixed_022.sol"),
    "EBG-023": ("vuln_023.sol", "fixed_023.sol"),
    "EBG-024": ("vuln_024.sol", "fixed_024.sol"),
    "EBG-025": ("vuln_025.sol", "fixed_025.sol"),
    "EBG-026": ("vuln_026.sol", "fixed_026.sol"),
    "EBG-027": ("vuln_027.sol", "fixed_027.sol"),
    "EBG-028": ("vuln_028.sol", "fixed_028.sol"),
    "EBG-029": ("vuln_029.sol", "fixed_029.sol"),
    "EBG-030": ("vuln_030.sol", "fixed_030.sol"),
    "EBG-031": ("vuln_031.sol", "fixed_031.sol"),
    "EBG-032": ("vuln_032.sol", "fixed_032.sol"),
    "EBG-033": ("vuln_033.sol", "fixed_033.sol"),
    "EBG-034": ("vuln_034.sol", "fixed_034.sol"),
    "EBG-035": ("vuln_035.sol", "fixed_035.sol"),
    "EBG-036": ("vuln_036.sol", "fixed_036.sol"),
    "EBG-037": ("vuln_037.sol", "fixed_037.sol"),
    "EBG-038": ("vuln_038.sol", "fixed_038.sol"),
    "EBG-039": ("vuln_039.sol", "fixed_039.sol"),
    "EBG-040": ("vuln_040.sol", "fixed_040.sol"),
    "EBG-041": ("vuln_041.sol", "fixed_041.sol"),
    "EBG-042": ("vuln_042.sol", "fixed_042.sol"),
    "EBG-043": ("vuln_043.sol", "fixed_043.sol"),
    "EBG-044": ("vuln_044.sol", "fixed_044.sol"),
}


def rule_ids(path):
    return {f.rule_id for f in scan_file(path)}


class TestDetectors(unittest.TestCase):
    def test_each_detector_fires_on_vulnerable_and_not_on_fixed(self):
        for rule_id, (vuln, fixed) in CASES.items():
            with self.subTest(rule=rule_id):
                self.assertIn(rule_id, rule_ids(FIXTURES / vuln),
                              f"{rule_id} did not fire on {vuln}")
                self.assertNotIn(rule_id, rule_ids(FIXTURES / fixed),
                                 f"{rule_id} false-positive on {fixed}")

    def test_fixtures_have_no_unexpected_cross_fire(self):
        # A fixture should only trigger its own detector (plus, at most,
        # the generic EBG-004-style constants it deliberately contains).
        # This catches a new detector accidentally flagging every file.
        for rule_id, (vuln, fixed) in CASES.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(rule_ids(FIXTURES / vuln), {rule_id},
                                 f"{vuln} triggered extra rules")
                self.assertEqual(rule_ids(FIXTURES / fixed), set(),
                                 f"{fixed} triggered rules")


if __name__ == "__main__":
    unittest.main()
