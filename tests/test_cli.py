import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from sbomdiff.cli import EXIT_DRIFT, EXIT_OK, EXIT_USAGE, main


def write(components):
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": components,
    }
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    handle.write(json.dumps(document))
    handle.close()
    return handle.name


BEFORE = [{"name": "requests", "version": "2.30.0", "purl": "pkg:pypi/requests@2.30.0"}]
AFTER = BEFORE + [{"name": "left-pad", "version": "1.0.0", "purl": "pkg:pypi/left-pad@1.0.0",
                   "licenses": [{"license": {"id": "AGPL-3.0"}}]}]


class CliTests(unittest.TestCase):
    def setUp(self):
        self.paths = []

    def tearDown(self):
        for path in self.paths:
            os.unlink(path)

    def pair(self, before, after):
        first, second = write(before), write(after)
        self.paths.extend([first, second])
        return first, second

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_reports_added_component(self):
        code, out, _ = self.run_cli(list(self.pair(BEFORE, AFTER)))
        self.assertEqual(code, EXIT_OK)
        self.assertIn("left-pad@1.0.0", out)

    def test_fail_on_added(self):
        code, _, _ = self.run_cli(list(self.pair(BEFORE, AFTER)) + ["--fail-on", "added"])
        self.assertEqual(code, EXIT_DRIFT)

    def test_no_drift_exits_zero_even_with_fail_on(self):
        code, _, _ = self.run_cli(list(self.pair(BEFORE, BEFORE)) + ["--fail-on", "any"])
        self.assertEqual(code, EXIT_OK)

    def test_licence_fail_flag(self):
        code, _, _ = self.run_cli(list(self.pair(BEFORE, AFTER)) + ["--licence-fail"])
        self.assertEqual(code, EXIT_DRIFT)

    def test_licence_attention_section(self):
        _, out, _ = self.run_cli(list(self.pair(BEFORE, AFTER)))
        self.assertIn("licence attention:", out)

    def test_json_summary(self):
        _, out, _ = self.run_cli(list(self.pair(BEFORE, AFTER)) + ["--json"])
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["added"], 1)
        self.assertEqual(payload["licence_attention"], ["left-pad@1.0.0"])

    def test_bad_sbom_exits_usage(self):
        good = write(BEFORE)
        bad = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        bad.write("{}")
        bad.close()
        self.paths.extend([good, bad.name])
        code, _, err = self.run_cli([good, bad.name])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("sbomdiff:", err)

    def test_version_change_line(self):
        after = [{"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"}]
        _, out, _ = self.run_cli(list(self.pair(BEFORE, after)))
        self.assertIn("2.30.0 -> 2.31.0", out)

    def test_missing_argument_is_usage_error(self):
        with self.assertRaises(SystemExit):
            self.run_cli([])


if __name__ == "__main__":
    unittest.main()
