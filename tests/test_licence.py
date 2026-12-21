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
