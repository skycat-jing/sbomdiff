"""Compare two component maps and describe what changed.

The output is deliberately narrow: a reviewer wants to know what entered the build,
what left it, what changed version, and which of those changes carry a licence or
integrity risk. Dependency counts alone are not a review.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .parse import Component, Sbom


class Change(str, Enum):
    ADDED = "added"
    REMOVED = "removed"
    VERSION = "version-changed"
    LICENSE = "license-changed"
    INTEGRITY = "hash-changed"


@dataclass(frozen=True)
class Delta:
    change: Change
    key: str
    before: Component | None
    after: Component | None
    detail: str = ""

    @property
    def label(self) -> str:
        component = self.after or self.before
        return component.label if component else self.key


@dataclass(frozen=True)
class Comparison:
    before: Sbom
    after: Sbom
    deltas: tuple[Delta, ...]

    def of(self, change: Change) -> list[Delta]:
        return [delta for delta in self.deltas if delta.change is change]

    @property
    def unchanged(self) -> int:
        """Components present on both sides with the same version, licence and hash."""
        touched = {
            delta.key
            for delta in self.deltas
            if delta.change in (Change.VERSION, Change.LICENSE, Change.INTEGRITY)
        }
        shared = set(self.before.by_key()) & set(self.after.by_key())
        return len(shared - touched)


def _license_note(before: Component, after: Component) -> str:
    return f"{','.join(before.licenses) or 'none'} -> {','.join(after.licenses) or 'none'}"


def compare(before: Sbom, after: Sbom) -> Comparison:
    old = before.by_key()
    new = after.by_key()
    deltas: list[Delta] = []

    for key in sorted(old.keys() - new.keys()):
        deltas.append(Delta(Change.REMOVED, key, old[key], None))
    for key in sorted(new.keys() - old.keys()):
        deltas.append(Delta(Change.ADDED, key, None, new[key]))
    for key in sorted(old.keys() & new.keys()):
        left, right = old[key], new[key]
        if left.version != right.version:
            deltas.append(
                Delta(
                    Change.VERSION,
                    key,
                    left,
                    right,
                    detail=f"{left.version or '?'} -> {right.version or '?'}",
                )
            )
        if left.licenses != right.licenses:
            deltas.append(
                Delta(Change.LICENSE, key, left, right, detail=_license_note(left, right))
            )
        if left.hashes and right.hashes and left.hashes != right.hashes:
            deltas.append(
                Delta(
                    Change.INTEGRITY,
                    key,
                    left,
                    right,
                    detail="same version, different artifact hash",
                )
            )

    return Comparison(before=before, after=after, deltas=tuple(deltas))


RISKY_LICENSES = ("GPL-3.0", "AGPL-3.0", "SSPL-1.0", "BUSL-1.1", "GPL-2.0")


def licence_escalations(comparison: Comparison) -> list[Delta]:
    """Added or licence-changed components that bring a copyleft-style licence in."""
    flagged: list[Delta] = []
    for delta in comparison.deltas:
        if delta.change is Change.LICENSE:
            new_terms = set(delta.after.licenses if delta.after else ())
            old_terms = set(delta.before.licenses if delta.before else ())
            if new_terms & set(RISKY_LICENSES) and not old_terms & set(RISKY_LICENSES):
                flagged.append(delta)
        elif delta.change is Change.ADDED and delta.after:
            if set(delta.after.licenses) & set(RISKY_LICENSES):
                flagged.append(delta)
    return flagged
