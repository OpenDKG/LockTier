#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""CI drift gate: verifies release-manifest.json against Directory.Build.props, README.md, and docs."""

from __future__ import annotations

import json
import pathlib
import re
import sys


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    manifest_path = root / "release-manifest.json"
    if not manifest_path.is_file():
        print("ERROR: release-manifest.json is missing.", file=sys.stderr)
        return 1

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    version = str(manifest.get("version", "")).strip()
    layers_count = int(manifest.get("layersCount", 0))
    harnesses_count = int(manifest.get("aiHarnessesCount", 0))
    errors: list[str] = []

    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?", version):
        errors.append(f"release-manifest.json: invalid version '{version}'")
    if layers_count != 13:
        errors.append(f"release-manifest.json: expected layersCount=13, got {layers_count}")
    if harnesses_count != 12:
        errors.append(f"release-manifest.json: expected aiHarnessesCount=12, got {harnesses_count}")

    props_text = (root / "Directory.Build.props").read_text(encoding="utf-8")
    m = re.search(r"<Version>\s*([^<\s]+)\s*</Version>", props_text)
    if not m:
        errors.append("Directory.Build.props: <Version> tag not found")
    elif m.group(1) != version:
        errors.append(
            f"Version drift: Directory.Build.props has '{m.group(1)}' but release-manifest.json has '{version}'"
        )

    readme_path = root / "README.md"
    readme_text = readme_path.read_text(encoding="utf-8")
    if re.search(r"\b12\s+(layers|protection layers|slojeva)\b", readme_text, re.IGNORECASE):
        errors.append("README.md: stale '12 layers' reference found (expected 13)")
    if re.search(r"\bTauri\b", readme_text, re.IGNORECASE):
        errors.append("README.md: stale 'Tauri' reference found (stack is C#/.NET 10 + Rust)")
    if "/main/scripts/" in readme_text:
        errors.append("README.md: unpinned '/main/scripts/' installer URL found (pin to release tag)")
    if re.search(r"\b11\s+AI\s+harnesses\b", readme_text, re.IGNORECASE):
        errors.append("README.md: stale '11 AI harnesses' reference found (expected 12)")

    changelog_text = (root / "docs" / "CHANGELOG.md").read_text(encoding="utf-8")
    if f"## [{version}]" not in changelog_text:
        errors.append(f"docs/CHANGELOG.md: missing '## [{version}]' section")

    if errors:
        print("Release manifest drift check FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"Release manifest drift check PASSED: version={version}, layers={layers_count}, harnesses={harnesses_count}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
