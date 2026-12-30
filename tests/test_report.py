import unittest

from techfoot.report import compute_risk_score


class RiskScoringTests(unittest.TestCase):
    def test_cpe_correlated_critical_is_high_risk(self):
        result = compute_risk_score([{
            "severity": "CRITICAL", "cvss_score": 9.8,
            "match_type": "cpe", "known_exploited": False,
        }])
        self.assertEqual(result["level"], "Critical")
        self.assertEqual(result["cpe_correlated"], 1)
        self.assertEqual(result["keyword_candidates"], 0)

    def test_keyword_only_match_is_unverified_not_confirmed_high_risk(self):
        result = compute_risk_score([{
            "severity": "CRITICAL", "cvss_score": 10.0,
            "match_type": "keyword", "known_exploited": False,
        }])
        self.assertEqual(result["level"], "Unverified")
        self.assertEqual(result["critical"], 0)
        self.assertEqual(result["keyword_candidates"], 1)

    def test_cpe_kev_match_escalates_to_critical(self):
        result = compute_risk_score([{
            "severity": "LOW", "cvss_score": 2.0,
            "match_type": "cpe", "known_exploited": True,
        }])
        self.assertEqual(result["level"], "Critical")
        self.assertEqual(result["known_exploited_count"], 1)

    def test_empty_results_have_zero_score(self):
        result = compute_risk_score([])
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["level"], "None")


if __name__ == "__main__":
    unittest.main()
