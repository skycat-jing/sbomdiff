import json
import os
import tempfile
import unittest
from pathlib import Path

from sbomdiff.parse import SbomError, load


def write(document):
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    handle.write(json.dumps(document))
    handle.close()
    return handle.name


def sbom(components, metadata=None):
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }
    if metadata is not None:
        document["metadata"] = metadata
    return document


class LoadTests(unittest.TestCase):
    def setUp(self):
        self.paths = []

    def tearDown(self):
        for path in self.paths:
            os.unlink(path)

    def load(self, document):
        path = write(document)
        self.paths.append(path)
        return load(Path(path))

    def test_reads_components(self):
        document = sbom([{"name": "requests", "version": "2.31.0"}])
        result = self.load(document)
        self.assertEqual(result.spec, "1.5")
        self.assertEqual(result.components[0].name, "requests")

    def test_metadata_root_component_is_kept_separate(self):
        document = sbom(
            [{"name": "urllib3", "version": "2.0.0"}],
            metadata={"component": {"name": "myapp", "version": "1.0.0"}},
        )
        result = self.load(document)
        self.assertEqual([component.name for component in result.components], ["urllib3"])
        self.assertEqual(result.root.name, "myapp")

    def test_no_metadata_means_no_root(self):
        self.assertIsNone(self.load(sbom([{"name": "a"}])).root)

    def test_component_without_name_is_skipped(self):
        document = sbom([{"version": "1.0"}, {"name": "ok"}])
        self.assertEqual([c.name for c in self.load(document).components], ["ok"])

    def test_licence_id_and_expression(self):
        document = sbom(
            [
                {
                    "name": "a",
                    "licenses": [
                        {"license": {"id": "MIT"}},
                        {"expression": "Apache-2.0 OR MIT"},
                    ],
                }
            ]
        )
        self.assertEqual(
            self.load(document).components[0].licenses, ("Apache-2.0 OR MIT", "MIT")
        )

    def test_licence_name_fallback(self):
        document = sbom([{"name": "a", "licenses": [{"license": {"name": "Custom"}}]}])
        self.assertEqual(self.load(document).components[0].licenses, ("Custom",))

    def test_hashes_are_alg_and_content(self):
        document = sbom(
            [
                {
                    "name": "a",
                    "hashes": [{"alg": "SHA-256", "content": "abc"}],
                }
            ]
        )
        self.assertEqual(self.load(document).components[0].hashes, ("SHA-256:abc",))

    def test_not_cyclonedx(self):
        path = write({"components": []})
        self.paths.append(path)
        with self.assertRaises(SbomError) as caught:
            load(Path(path))
        self.assertIn("not a CycloneDX SBOM", str(caught.exception))

    def test_broken_json_reports_line(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write('{"bomFormat": ')
        handle.close()
        self.paths.append(handle.name)
        with self.assertRaises(SbomError) as caught:
            load(Path(handle.name))
        self.assertIn("not valid JSON", str(caught.exception))

    def test_missing_file(self):
        with self.assertRaises(SbomError) as caught:
            load(Path("/nonexistent/bom.json"))
        self.assertIn("cannot read", str(caught.exception))


class IdentityTests(unittest.TestCase):
    def test_purl_without_version_is_the_key(self):
        document = sbom(
            [{"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"}]
        )
        path = write(document)
        try:
            component = load(Path(path)).components[0]
            self.assertEqual(component.key, "pkg:pypi/requests")
        finally:
            os.unlink(path)

    def test_name_is_the_fallback_key(self):
        document = sbom([{"name": "Requests", "version": "1"}])
        path = write(document)
        try:
            self.assertEqual(load(Path(path)).components[0].key, "requests")
        finally:
            os.unlink(path)

    def test_duplicate_key_keeps_first(self):
        document = sbom(
            [
                {"name": "a", "version": "1", "purl": "pkg:pypi/a@1"},
                {"name": "a", "version": "2", "purl": "pkg:pypi/a@2"},
            ]
        )
        path = write(document)
        try:
            mapping = load(Path(path)).by_key()
            self.assertEqual(mapping["pkg:pypi/a"].version, "1")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
