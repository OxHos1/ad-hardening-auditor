"""Tests for tools/ad_report.py using the bundled sample data.

Run with:  python3 -m pytest tests/   (or plain unittest)
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import ad_report  # noqa: E402

SAMPLE = (
    Path(__file__).resolve().parents[1] / "sample-data" / "sample-findings.json"
)


class TestSampleReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = ad_report.load_report(SAMPLE)
        cls.summary = ad_report.summarise(cls.report)

    def test_sample_is_labelled(self):
        self.assertTrue(self.report.get("sampleData"))
        self.assertIn("SAMPLE DATA", self.report.get("note", ""))

    def test_totals_match_summary_block(self):
        self.assertEqual(self.summary["total"], len(self.report["findings"]))
        self.assertEqual(
            self.summary["by_severity"],
            {k: self.report["summary"][k] for k in ad_report.SEVERITIES},
        )

    def test_risk_score(self):
        # 3 Critical (30) + 5 High (35) + 5 Medium (20) + 1 Low (1) = 86
        self.assertEqual(self.summary["risk_score"], 86)
        self.assertEqual(self.summary["risk_rating"], "Critical")

    def test_all_checks_present(self):
        expected = {f"ADH-{i:03d}" for i in range(1, 11)}
        self.assertEqual(set(self.summary["by_check"]), expected)

    def test_renderers_produce_output(self):
        md = ad_report.render_markdown(self.summary)
        self.assertIn("86/100", md)
        self.assertIn("svc-sql", md)
        html_out = ad_report.render_html(self.summary)
        self.assertIn("<html", html_out)
        self.assertIn("lab.local", html_out)

    def test_bare_list_input(self):
        findings = json.loads(SAMPLE.read_text())["findings"]
        tmp = Path(self.id().replace(".", "_") + ".json")
        try:
            tmp.write_text(json.dumps(findings))
            report = ad_report.load_report(tmp)
            self.assertEqual(len(report["findings"]), len(findings))
        finally:
            tmp.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
