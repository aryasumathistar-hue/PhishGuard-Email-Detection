import unittest

from analyzer import analyze_email
from detector import (
    analyze_email_headers,
    analyze_url_structure,
    detect_suspicious_links,
    detect_suspicious_sender,
)


class DetectorTests(unittest.TestCase):
    def test_neutral_email_is_safe(self):
        result = analyze_email(
            "The library will remain closed on Saturday.",
            "office@college.edu",
        )
        self.assertEqual(result["classification"], "SAFE")
        self.assertGreaterEqual(result["risk_score"], 0)
        self.assertLessEqual(result["risk_score"], 100)

    def test_suspicious_domain_is_flagged_for_review(self):
        result = analyze_email(
            "Visit https://example.xyz for more information.",
            "admin@example.com",
        )
        self.assertEqual(result["classification"], "SUSPICIOUS")
        self.assertTrue(result["domain_warnings"])

    def test_high_risk_brand_impersonation_is_phishing(self):
        result = analyze_email(
            "Visit https://paypal-secure.example.top",
            "security@example.com",
        )
        self.assertEqual(result["classification"], "PHISHING")
        self.assertTrue(result["brand_warnings"])

    def test_urgent_credential_request_scores_as_phishing(self):
        result = analyze_email(
            "URGENT! Verify your account immediately.",
            "support@example.com",
        )
        self.assertEqual(result["classification"], "PHISHING")
        self.assertIn("verify your account", result["keywords"])

    def test_sender_validation_uses_second_positional_argument(self):
        result = analyze_email("Please review this request.", "not-an-address")
        self.assertEqual(
            result["sender_warnings"],
            ["Invalid sender email format"],
        )
        self.assertEqual(
            detect_suspicious_sender("not-an-address"),
            ["Invalid sender email format"],
        )

    def test_shortened_url_is_detected(self):
        self.assertEqual(
            detect_suspicious_links("Visit https://bit.ly/example"),
            ["https://bit.ly/example"],
        )

    def test_ip_address_in_url_is_reported(self):
        warnings = analyze_url_structure("Visit http://192.0.2.1/login")
        self.assertTrue(any("IP address" in warning for warning in warnings))

    def test_header_mismatch_is_reported(self):
        warnings = analyze_email_headers(
            {
                "From": "sender@example.com",
                "Reply-To": "other@example.net",
                "Return-Path": "sender@example.com",
            }
        )
        self.assertEqual(len(warnings), 1)
        self.assertIn("Reply-To", warnings[0])


if __name__ == "__main__":
    unittest.main()
