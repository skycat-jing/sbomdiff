# sbomdiff

Most SBOM tools answer "what is in this build". The question that actually blocks a
release is "what changed since the build we shipped". A lockfile diff says a version
string moved; it does not say that a new transitive package entered, or that the
package you just bumped now carries a different licence.

`sbomdiff` reads two CycloneDX documents and reports the delta as a reviewer would:
components added, components removed, versions changed, licences changed, and
artifacts whose hash changed under an unchanged version. It reads files only. It never
resolves, downloads or contacts a package registry.

## Install and run

```console
$ pip install .
$ sbomdiff sbom-before.json sbom-after.json
before: sbom-before.json (3 components)
after:  sbom-after.json (4 components)

added 2, removed 1, version changed 1, licence changed 0, hash changed 0, unchanged 1

added:
  orjson@3.9.10  [MIT]
  pdfkit-wrapper@0.3.1  [AGPL-3.0]

removed:
  pyyaml@6.0  [MIT]

version changed:
  requests@2.32.0  (2.31.0 -> 2.32.0)

licence attention:
  pdfkit-wrapper@0.3.1  [AGPL-3.0]
```

In CI:

```console
$ sbomdiff old.json new.json --fail-on added --licence-fail
```

`--fail-on added` fails the job when any component appears. `--fail-on any` fails on
any change at all. `--licence-fail` fails when a copyleft-style licence enters the
build. Exit codes are 0 for a successful read, 1 for the drift you asked to fail on,
and 2 when a file could not be read.

`--json` prints the same information for a comment bot:

```json
{
  "summary": {"added": 2, "removed": 1, "version_changed": 1, "licence_changed": 0,
              "hash_changed": 0, "unchanged": 1},
  "deltas": [{"change": "added", "component": "pkg:pypi/orjson", "label": "orjson@3.9.10", "detail": ""}],
  "licence_attention": ["pdfkit-wrapper@0.3.1"]
}
```

## How components are paired

Identity is the purl with the version stripped, so `pkg:pypi/pyyaml@6.0` and
`pkg:pypi/pyyaml@6.0.1` are the same dependency at two versions, and a display-name
change from `PyYAML` to `pyyaml` is not mistaken for a package swap. A component with
no purl falls back to its lowercased name, which is weaker: two packages with the same
name from different ecosystems would be merged. Give the SBOM purls.

The component in `metadata.component` is the artifact being described, not a
dependency. It is kept on `Sbom.root` and left out of the comparison, so bumping your
own application version does not appear as a new package.

## What counts as drift

| Change | Meaning |
| --- | --- |
| `added` | Present after, absent before |
| `removed` | Present before, absent after |
| `version-changed` | Same identity, different version string |
| `licence-changed` | Same version, different `licenses` field |
| `hash-changed` | Same version, different `hashes` |

`hash-changed` is the interesting one for supply-chain review: a package republished
under the same version number will show up here and nowhere in a lockfile diff. It is
only reported when both SBOMs carry hashes, because a missing hash is a gap in the
document, not a change in the artifact.

## Licence attention

`--licence-fail` and the `licence attention` section flag components that arrive with
`GPL-2.0`, `GPL-3.0`, `AGPL-3.0`, `SSPL-1.0` or `BUSL-1.1` when they did not carry one
of those before. This is a prompt to read the licence, not a legal verdict: a build
tool used at compile time and a library linked into the shipped binary have very
different obligations under the same licence string.

## Limits

- CycloneDX JSON only. SPDX and CycloneDX XML are not read.
- No VEX or vulnerability data: this compares composition, not risk.
- `bom-ref` is ignored, so two components that share a purl collapse to one.
- Licence detection is a string match on the licence field. `SEE LICENSE IN ...` and
  custom names are reported as-is.
- A version change is a string comparison. `1.0` and `1.0.0` are different versions.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT.
