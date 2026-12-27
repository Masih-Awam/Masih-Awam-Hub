#!/usr/bin/env python3
"""Derive the next Nexus patch version from authoritative Hub release records.

Usage:
  release_version.py --releases releases.json --tags tags.json

Outputs the next version (for example 0.1.0) to stdout. Matching records use
the dedicated public tag prefix nexus-vX.Y.Z; drafts, prereleases, unrelated
Hub project tags/releases, and malformed matching tags do not count as
completed Nexus releases.
"""

import argparse
import json
import re
import sys

TAG_RE = re.compile(r"^nexus-v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")


def parse_records(releases):
    versions = []
    for release in releases:
        if release.get("draft") or release.get("prerelease"):
            continue
        tag = (release.get("tag_name") or "").strip()
        if not tag.startswith("nexus-v"):
            continue
        match = TAG_RE.match(tag)
        if not match:
            raise ValueError(f"malformed Nexus release tag: {tag}")
        versions.append(tuple(int(part) for part in match.groups()))
    return versions


def next_version(releases, tags):
    versions = parse_records(releases)
    if versions:
        major, minor, patch = max(versions)
        candidate = (major, minor, patch + 1)
    else:
        candidate = (0, 1, 0)
    tag = f"nexus-v{candidate[0]}.{candidate[1]}.{candidate[2]}"
    tag_names = {item.get("name", "") for item in tags if isinstance(item, dict)}
    if tag in tag_names:
        raise ValueError(f"release tag already exists without a completed release record: {tag}")
    return f"{candidate[0]}.{candidate[1]}.{candidate[2]}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--releases", required=True)
    parser.add_argument("--tags", required=True)
    args = parser.parse_args()
    with open(args.releases, encoding="utf-8") as handle:
        releases = json.load(handle)
    with open(args.tags, encoding="utf-8") as handle:
        tags = json.load(handle)
    if not isinstance(releases, list) or not isinstance(tags, list):
        raise ValueError("releases and tags must be JSON arrays")
    print(next_version(releases, tags))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - fail closed with a short reason
        print(f"status=FAIL reason=version_derivation_failed detail={type(exc).__name__}", file=sys.stderr)
        sys.exit(1)
