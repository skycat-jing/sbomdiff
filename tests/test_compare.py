import unittest

from sbomdiff.compare import Change, compare, licence_escalations
from sbomdiff.parse import Component, Sbom


def component(name, version="1.0", purl=None, licenses=(), hashes=()):
    return Component(
        name=name,
        version=version,
        purl=purl if purl is not None else f"pkg:pypi/{name}@{version}",
        licenses=licenses,
        hashes=hashes,
    )


def sbom(path, components):
    return Sbom(path=path, spec="1.5", components=tuple(components))


class AddedRemovedTests(unittest.TestCase):
    def test_added_component(self):
        before = sbom("a.json", [component("requests")])
        after = sbom("b.json", [component("requests"), component("httpx")])
        result = compare(before, after)
        added = result.of(Change.ADDED)
        self.assertEqual([d.label for d in added], ["httpx@1.0"])

    def test_removed_component(self):
        before = sbom("a.json", [component("requests"), component("httpx")])
        after = sbom("b.json", [component("requests")])
        removed = compare(before, after).of(Change.REMOVED)
        self.assertEqual([d.label for d in removed], ["httpx@1.0"])

    def test_no_change_reports_nothing(self):
        same = [component("requests")]
        result = compare(sbom("a.json", same), sbom("b.json", same))
        self.assertEqual(result.deltas, ())
        self.assertEqual(result.unchanged, 1)


class VersionTests(unittest.TestCase):
    def test_version_change_is_reported_with_both_versions(self):
        before = sbom("a.json", [component("requests", "2.30.0")])
        after = sbom("b.json", [component("requests", "2.31.0")])
        delta = compare(before, after).of(Change.VERSION)[0]
        self.assertEqual(delta.detail, "2.30.0 -> 2.31.0")
        self.assertEqual(delta.label, "requests@2.31.0")

    def test_rename_with_same_purl_is_a_version_change_not_add_remove(self):
        before = sbom("a.json", [component("PyYAML", "6.0", purl="pkg:pypi/pyyaml@6.0")])
        after = sbom("b.json", [component("pyyaml", "6.0.1", purl="pkg:pypi/pyyaml@6.0.1")])
        result = compare(before, after)
        self.assertEqual(len(result.of(Change.VERSION)), 1)
        self.assertEqual(result.of(Change.ADDED), [])
        self.assertEqual(result.of(Change.REMOVED), [])

    def test_same_version_is_not_reported(self):
        result = compare(
            sbom("a.json", [component("x", "1.0")]), sbom("b.json", [component("x", "1.0")])
        )
        self.assertEqual(result.of(Change.VERSION), [])


class LicenceAndHashTests(unittest.TestCase):
    def test_licence_change(self):
        before = sbom("a.json", [component("x", licenses=("MIT",))])
        after = sbom("b.json", [component("x", licenses=("Apache-2.0",))])
        delta = compare(before, after).of(Change.LICENSE)[0]
        self.assertEqual(delta.detail, "MIT -> Apache-2.0")

    def test_licence_added_where_none_was(self):
        before = sbom("a.json", [component("x")])
        after = sbom("b.json", [component("x", licenses=("MIT",))])
        self.assertEqual(compare(before, after).of(Change.LICENSE)[0].detail, "none -> MIT")

    def test_hash_change_same_version(self):
        before = sbom("a.json", [component("x", hashes=("SHA-256:aaa",))])
        after = sbom("b.json", [component("x", hashes=("SHA-256:bbb",))])
        delta = compare(before, after).of(Change.INTEGRITY)[0]
        self.assertIn("different artifact hash", delta.detail)

    def test_missing_hash_on_one_side_is_not_a_change(self):
        before = sbom("a.json", [component("x")])
        after = sbom("b.json", [component("x", hashes=("SHA-256:bbb",))])
        self.assertEqual(compare(before, after).of(Change.INTEGRITY), [])


class LicenceEscalationTests(unittest.TestCase):
    def test_new_copyleft_dependency_is_flagged(self):
        before = sbom("a.json", [component("x")])
        after = sbom("b.json", [component("x"), component("y", licenses=("AGPL-3.0",))])
        self.assertEqual(len(licence_escalations(compare(before, after))), 1)

    def test_permissive_addition_is_not_flagged(self):
        before = sbom("a.json", [component("x")])
        after = sbom("b.json", [component("x"), component("y", licenses=("MIT",))])
        self.assertEqual(licence_escalations(compare(before, after)), [])

    def test_upgrade_into_copyleft_is_flagged(self):
        before = sbom("a.json", [component("y", "1.0", licenses=("MIT",))])
        after = sbom("b.json", [component("y", "2.0", licenses=("GPL-3.0",))])
        self.assertEqual(len(licence_escalations(compare(before, after))), 1)

    def test_already_copyleft_staying_copyleft_is_not_flagged(self):
        before = sbom("a.json", [component("y", "1.0", licenses=("GPL-3.0",))])
        after = sbom("b.json", [component("y", "2.0", licenses=("GPL-3.0",))])
        self.assertEqual(licence_escalations(compare(before, after)), [])


class CountTests(unittest.TestCase):
    def test_unchanged_excludes_touched_components(self):
        before = sbom("a.json", [component("a"), component("b"), component("c")])
        after = sbom("b.json", [component("a"), component("b", "2.0"), component("d")])
        result = compare(before, after)
        self.assertEqual(result.unchanged, 1)
        self.assertEqual(len(result.of(Change.VERSION)), 1)
        self.assertEqual(len(result.of(Change.ADDED)), 1)
        self.assertEqual(len(result.of(Change.REMOVED)), 1)


if __name__ == "__main__":
    unittest.main()
