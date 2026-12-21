"""Read a CycloneDX SBOM into a flat component list."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class SbomError(ValueError):
    """The file is not an SBOM we can read."""


@dataclass(frozen=True)
class Component:
    name: str
    version: str
    purl: str
    licenses: tuple[str, ...] = ()
    hashes: tuple[str, ...] = ()
    scope: str = ""

    @property
    def key(self) -> str:
        """Identity used to pair a component across two SBOMs.

        The purl without its version survives a version bump and a rename of the
        display name, which is what makes a diff readable.
        """
        if self.purl:
            return self.purl.split("@", 1)[0]
        return self.name.lower()

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version}" if self.version else self.name


@dataclass(frozen=True)
class Sbom:
    path: str
    spec: str
    components: tuple[Component, ...] = field(default_factory=tuple)
    root: Component | None = None

    def by_key(self) -> dict[str, Component]:
        result: dict[str, Component] = {}
        for component in self.components:
            # A duplicated purl keeps the first entry; CycloneDX allows repeats
            # only for genuinely different build inputs, which we cannot tell apart.
            result.setdefault(component.key, component)
        return result


def _licenses(raw: Any) -> tuple[str, ...]:
    found: list[str] = []
    if not isinstance(raw, list):
        return ()
    for item in raw:
        if not isinstance(item, dict):
            continue
        license_block = item.get("license")
        if isinstance(license_block, dict):
            value = license_block.get("id") or license_block.get("name")
            if isinstance(value, str) and value.strip():
                found.append(value.strip())
        expression = item.get("expression")
        if isinstance(expression, str) and expression.strip():
            found.append(expression.strip())
    return tuple(sorted(set(found)))


def _hashes(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, list):
        return ()
    return tuple(
        sorted(
            f"{item.get('alg')}:{item.get('content')}"
            for item in raw
            if isinstance(item, dict) and item.get("content")
        )
    )


def _component(raw: dict[str, Any]) -> Component | None:
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    version = raw.get("version")
    purl = raw.get("purl")
    scope = raw.get("scope")
    return Component(
        name=name.strip(),
        version=version.strip() if isinstance(version, str) else "",
        purl=purl.strip() if isinstance(purl, str) else "",
        licenses=_licenses(raw.get("licenses")),
        hashes=_hashes(raw.get("hashes")),
        scope=scope if isinstance(scope, str) else "",
    )


def load(path: Path) -> Sbom:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SbomError(f"{path} is not valid JSON at line {exc.lineno}: {exc.msg}") from exc
    except OSError as exc:
        raise SbomError(f"cannot read {path}: {exc.strerror or exc}") from exc
    if not isinstance(raw, dict):
        raise SbomError(f"{path} does not contain a JSON object")

    spec = raw.get("specVersion")
    if raw.get("bomFormat") != "CycloneDX" or not isinstance(spec, str):
        raise SbomError(
            f"{path} is not a CycloneDX SBOM (bomFormat/specVersion missing)"
        )

    components: list[Component] = []
    root_component: Component | None = None
    metadata = raw.get("metadata")
    if isinstance(metadata, dict):
        root = metadata.get("component")
        if isinstance(root, dict):
            # The metadata component is the artifact being described, not one of
            # its dependencies. Comparing it as a dependency would report the
            # application's own version bump as a new package.
            root_component = _component(root)

    raw_components = raw.get("components")
    if isinstance(raw_components, list):
        for item in raw_components:
            if isinstance(item, dict):
                parsed = _component(item)
                if parsed is not None:
                    components.append(parsed)

    return Sbom(
        path=str(path), spec=spec, components=tuple(components), root=root_component
    )
