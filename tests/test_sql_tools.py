import unittest
from unittest.mock import patch

from netwatch.tools.audit import sql_check, sqlmap


def fake_fetch_factory(vulnerable=True):
    def fetch(url, timeout):
        if "SLEEP" in url:
            return 200, "item", 3.2 if vulnerable else 0.1
        if "%27" in url or "'" in url:
            if "AND" in url:
                if "'1'='1" in url.replace("%27", "'"):
                    return 200, "item page full", 0.1
                return 200, "no results", 0.1
            if vulnerable:
                return 500, "You have an error in your SQL syntax near ''", 0.1
            return 200, "item page full", 0.1
        return 200, "item page full", 0.1
    return fetch


class SqlCheckTests(unittest.TestCase):
    def test_error_signature(self):
        self.assertEqual(
            sql_check.find_error_signature("Warning: mysql_fetch_array()"), "MySQL")
        self.assertIsNone(sql_check.find_error_signature("all good"))

    def test_build_url_replaces_param(self):
        url = sql_check.build_url("http://x.test/p?id=1&cat=2", "id", "1'")
        self.assertIn("id=1%27", url)
        self.assertIn("cat=2", url)

    def test_vulnerable_detected(self):
        findings = sql_check.check("http://x.test/p?id=1", "id", 5, False,
                                   fetch=fake_fetch_factory(True))
        self.assertTrue(any("RENTAN" in f for f in findings))

    def test_safe_not_flagged(self):
        findings = sql_check.check("http://x.test/p?id=1", "id", 5, False,
                                   fetch=fake_fetch_factory(False))
        # boolean pair in the fake still differs; ensure no error-based claim
        self.assertFalse(any("error-based" in f for f in findings))

    def test_no_param_rejected(self):
        with patch("builtins.print") as mock_print:
            sql_check._run({"URL": "http://x.test/p", "PARAM": "",
                            "TIME_BASED": "false", "TIMEOUT": "5"}, None)
        self.assertIn("parameter", mock_print.call_args[0][0])


class SqlmapTests(unittest.TestCase):
    BASE = {"URL": "http://x.test/p?id=1", "PARAM": "", "LEVEL": "1",
            "RISK": "1", "TECHNIQUE": "", "DBMS": "", "DUMP": "false"}

    def test_command_defaults_detection_only(self):
        cmd = sqlmap.build_command(self.BASE)
        self.assertEqual(cmd[:3], ["sqlmap", "-u", self.BASE["URL"]])
        self.assertIn("--batch", cmd)
        self.assertNotIn("--dbs", cmd)

    def test_command_options(self):
        cmd = sqlmap.build_command({**self.BASE, "PARAM": "id",
                                    "TECHNIQUE": "BE", "DUMP": "true"})
        self.assertIn("-p", cmd)
        self.assertIn("--technique=BE", cmd)
        self.assertIn("--dbs", cmd)

    def test_bad_level_rejected(self):
        with patch("builtins.print") as mock_print:
            sqlmap._run({**self.BASE, "LEVEL": "9"}, None)
        self.assertIn("LEVEL", mock_print.call_args[0][0])

    def test_missing_sqlmap_message(self):
        with patch("builtins.print") as mock_print, \
                patch("netwatch.tools.audit.sqlmap.shutil.which", return_value=None):
            sqlmap._run(self.BASE, None)
        text = " ".join(str(c) for c in mock_print.call_args_list)
        self.assertIn("pip install sqlmap", text)


if __name__ == "__main__":
    unittest.main()
