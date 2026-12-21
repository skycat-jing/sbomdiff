"""Command-line entry point for sbomdiff."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .compare import Change, Comparison, compare, licence_escalations
from .parse import SbomError, load

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sbomdiff",
        description=(
            "Compare two CycloneDX SBOMs and report what changed. Reads files only."
        ),
    )
    parser.add_argument("before", help="baseline CycloneDX JSON file")
    parser.add_argument("after", help="new CycloneDX JSON file")
    parser.add_argument(
        "--fail-on",
        choices=["never", "added", "any"],
        default="never",
        help="exit 1 when the chosen kind of drift is present (default: never)",
    )
    parser.add_argument(
        "--licence-fail",
        action="store_true",
        help="also exit 1 when a copyleft-style licence enters the build",
    )
    parser.add_argument("--json", action="store_true", help="print the diff as JSON")
    return parser


def render_text(comparison: Comparison) -> str:
    lines = [
        f"before: {comparison.before.path} ({len(comparison.before.components)} components)",
        f"after:  {comparison.after.path} ({len(comparison.after.components)} components)",
        "",
    ]
    added = comparison.of(Change.ADDED)
    removed = comparison.of(Change.REMOVED)
    versioned = comparison.of(Change.VERSION)
    relicensed = comparison.of(Change.LICENSE)
    rehashed = comparison.of(Change.INTEGRITY)

    lines.append(
        f"added {len(added)}, removed {len(removed)}, version changed {len(versioned)}, "
        f"licence changed {len(relicensed)}, hash changed {len(rehashed)}, "
        f"unchanged {comparison.unchanged}"
    )

    for title, deltas in (
        ("added", added),
        ("removed", removed),
        ("version changed", versioned),
        ("licence changed", relicensed),
        ("hash changed", rehashed),
    ):
        if not deltas:
            continue
        lines.append("")
        lines.append(f"{title}:")
        for delta in deltas:
            if delta.detail and delta.change is not Change.ADDED and delta.change is not Change.REMOVED:
                lines.append(f"  {delta.label}  ({delta.detail})")
            else:
                holder = delta.after or delta.before
                terms = ",".join(holder.licenses if holder else ()) or "no licence field"
                lines.append(f"  {delta.label}  [{terms}]")

    escalations = licence_escalations(comparison)
    if escalations:
        lines.append("")
        lines.append("licence attention:")
        for delta in escalations:
            terms = ",".join((delta.after or delta.before).licenses)
            lines.append(f"  {delta.label}  [{terms}]")

    return "\n".join(lines)


def render_json(comparison: Comparison) -> str:
    payload = {
        "before": comparison.before.path,
        "after": comparison.after.path,
        "summary": {
            "added": len(comparison.of(Change.ADDED)),
            "removed": len(comparison.of(Change.REMOVED)),
            "version_changed": len(comparison.of(Change.VERSION)),
            "licence_changed": len(comparison.of(Change.LICENSE)),
            "hash_changed": len(comparison.of(Change.INTEGRITY)),
            "unchanged": comparison.unchanged,
        },
        "deltas": [
            {
                "change": delta.change.value,
                "component": delta.key,
                "label": delta.label,
                "detail": delta.detail,
            }
            for delta in comparison.deltas
        ],
        "licence_attention": [delta.label for delta in licence_escalations(comparison)],
    }
    return json.dumps(payload, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        before = load(Path(args.before))
        after = load(Path(args.after))
    except SbomError as exc:
        print(f"sbomdiff: {exc}", file=sys.stderr)
        return EXIT_USAGE

    comparison = compare(before, after)
    print(render_json(comparison) if args.json else render_text(comparison))

    if args.licence_fail and licence_escalations(comparison):
        return EXIT_DRIFT
    if args.fail_on == "any" and comparison.deltas:
        return EXIT_DRIFT
    if args.fail_on == "added" and comparison.of(Change.ADDED):
        return EXIT_DRIFT
    return EXIT_OK
