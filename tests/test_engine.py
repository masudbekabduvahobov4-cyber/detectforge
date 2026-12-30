import unittest

from detectforge import engine, parsers
from detectforge.__main__ import validate
from detectforge.web import render


class TestDetectForge(unittest.TestCase):
    def test_every_rule_passes_its_own_cases(self):
        self.assertEqual(validate(engine.load_rules("rules")), 0)

    def test_window_expires(self):
        events = [{"ts": i * 100, "action": "failed", "src_ip": "a"} for i in range(6)]
        rule = {"id": "t", "title": "t", "level": "high", "mitre": "T1110",
                "where": {"action": "failed"}, "count": 3, "window": 60}
        self.assertEqual(engine.evaluate(rule, events), [])

    def test_bad_lines_are_skipped(self):
        for source in parsers.PARSERS:
            self.assertEqual(parsers.parse_lines(source, ["garbage", "", "[1]"]), [])

    def test_dashboard_escapes_log_data(self):
        alert = {"ts": 0, "level": "high", "title": "t", "mitre": "T1", "entity": "<script>"}
        self.assertNotIn("<script>", render([alert]))


if __name__ == "__main__":
    unittest.main()
