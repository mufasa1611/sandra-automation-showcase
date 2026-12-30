"""The demo's two stories: a true success and a false one."""
import contextlib
import io
import json
import unittest
from unittest import mock

import demo


class DemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good, cls.bad = demo.run(demo.WANTED), demo.run(demo.CUT_SHORT)

    def test_a_proven_result_completes_and_frees_the_file(self):
        self.assertEqual(self.good["states"], ["QUEUED", "CLAIMED", "RUNNING", "VERIFYING", "COMPLETED"])
        self.assertIsNone(self.good["refused"])
        self.assertFalse(self.good["file_held"])

    def test_the_same_answer_with_a_wrong_file_is_not_a_success(self):
        self.assertEqual({k: self.bad["answer"][k] for k in ("ok", "exit_code")}, {"ok": True, "exit_code": 0})
        self.assertEqual(self.bad["refused"], "Observed bytes do not match requested content")
        self.assertEqual(self.bad["state_after_restart"], "VERIFYING")
        self.assertTrue(self.bad["file_held"])

    def test_a_new_check_releases_the_file_after_a_repair(self):
        self.assertEqual(self.bad["after_repair"], "COMPLETED")
        self.assertTrue(self.bad["released_after_repair"])

    def test_a_person_gets_text_and_a_file_gets_data(self):
        def output(terminal, *arguments):
            stream = io.StringIO()
            stream.isatty = lambda: terminal
            with mock.patch("sys.argv", ["demo.py", *arguments]), contextlib.redirect_stdout(stream):
                demo.main()
            return stream.getvalue()
        self.assertIn("NOT COMPLETED, stays VERIFYING", output(True))
        data = json.loads(output(False))
        self.assertEqual(data["state_after_restart"], "COMPLETED")
        self.assertTrue(data["false_success"]["file_still_reserved"])
        self.assertEqual(json.loads(output(True, "--json")), data)


if __name__ == "__main__":
    unittest.main()
