"""The rules a release has to pass. The release workflow runs this; it needs only the standard library.

    python scripts/check_release.py --tag v1.3.0rc1            # may this tag be built?
    python scripts/check_release.py --tag v1.3.0 --publish     # may it be published?

Always: the tag is ``v`` and the version in ``pyproject.toml`` and ``plugin.json``, and ``CHANGELOG.md`` has exactly one
section for that version (a candidate uses the section of its release) and none called "Unreleased". To publish, also: it is
not a candidate, and ``bench/OWED.md`` lists nothing under "Owed". Anything that cannot be read counts as a problem.

Exit status: 0 ready, 1 not ready (every problem is listed).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _package_version(root: Path) -> object:
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8")).get("project")
    return project.get("version") if isinstance(project, dict) else None


def _plugin_version(root: Path) -> object:
    plugin: object = json.loads((root / "plugin.json").read_text(encoding="utf-8"))
    return plugin.get("version") if isinstance(plugin, dict) else None


def version_problems(root: Path, version: str) -> list[str]:
    found: list[str] = []
    for name, read in (("pyproject.toml", _package_version), ("plugin.json", _plugin_version)):
        try:
            declared = read(root)
        except (OSError, ValueError) as exc:  # broken TOML, JSON and UTF-8 are all ValueErrors
            found.append(f"{name} cannot be read ({type(exc).__name__})")
            continue
        if declared != version:
            found.append(f"{name} says {declared}, the tag says {version}")
    return found


def changelog_problems(root: Path, release: str) -> list[str]:
    try:
        text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        return [f"CHANGELOG.md cannot be read ({type(exc).__name__})"]
    headings = re.findall(r"^## +(.*?) *$", text, re.MULTILINE)
    found: list[str] = []
    sections = sum(heading.split(" ")[0] == release for heading in headings)
    if sections != 1:
        found.append(f"CHANGELOG.md has {sections} sections for {release}, it must have one")
    if any("unreleased" in heading.lower() for heading in headings):
        found.append('CHANGELOG.md still has a section called "Unreleased"')
    return found


def owed_problems(root: Path) -> list[str]:
    """Every line under "Owed" that is not the head of the table is a check, so a list in another form is never "empty"."""
    try:
        text = (root / "bench" / "OWED.md").read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        return [f"bench/OWED.md cannot be read ({type(exc).__name__})"]
    sections = re.findall(r"^## Owed *\n(.*?)(?=^## |\Z)", text, re.MULTILINE | re.DOTALL)
    if len(sections) != 1:
        return [f'bench/OWED.md has {len(sections)} sections called "Owed", it must have one']
    lines = [line for line in sections[0].splitlines() if line.strip()]
    if len(lines) > 1 and re.fullmatch(r"\|(\s*:?-+:?\s*\|)+\s*", lines[1]):
        lines = lines[2:]
    return [f"{len(lines)} checks are still owed in bench/OWED.md"] if lines else []


def problems(root: Path, tag: str, *, publish: bool) -> list[str]:
    parts = re.fullmatch(r"v((\d+\.\d+\.\d+)(rc\d+)?)", tag, re.ASCII)
    if parts is None:
        return [f"{tag!r} is not a release tag: vX.Y.Z, or vX.Y.ZrcN for a candidate"]
    found = version_problems(root, parts[1]) + changelog_problems(root, parts[2])
    if publish:
        if parts[3]:
            found.append(f"{tag} is a candidate, and a candidate is never published")
        found += owed_problems(root)
    return found


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Check the rules of a release.")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--publish", action="store_true", help="also check the rules for publishing it")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    options = parser.parse_args(argv)
    found = problems(options.root, options.tag, publish=options.publish)
    if found:
        print(f"{options.tag}: not ready")
        print("\n".join(f"  - {problem}" for problem in found))
        return 1
    print(f"{options.tag}: ready")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
