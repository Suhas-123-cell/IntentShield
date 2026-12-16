"""Print the CHANGELOG.md section of one version, for the notes of its GitHub Release.

The section is everything under the heading ``## X.Y.Z - YYYY-MM-DD`` up to the next ``## `` heading, without the heading
itself. With --repo and --ref, a relative link such as ``[rules](docs/rules.md)`` becomes an absolute link to that file at
that ref, because a release page would read it relative to its own address. Usage:

    changelog_notes.py VERSION [--changelog CHANGELOG.md] [--repo OWNER/NAME --ref TAG]

VERSION may carry the tag's leading "v". Exits 1 when the section is missing or empty.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# A Markdown link or image target that is a path in the repository: not a URL, not an anchor, not an e-mail address.
_RELATIVE_LINK = re.compile(r"\]\((?![a-zA-Z][a-zA-Z0-9+.-]*:|#|/)([^)\s]+)\)")


def section(text: str, version: str) -> str | None:
    """The body of the ``## version - date`` section, stripped of blank lines at both ends, or None."""
    heading = re.compile(rf"^## {re.escape(version)} - \d{{4}}-\d{{2}}-\d{{2}}[ \t]*$", re.M)
    found = heading.search(text)
    if not found:
        return None
    following = re.compile(r"^## ", re.M).search(text, found.end())
    body = text[found.end():following.start() if following else len(text)]
    return body.strip("\n").rstrip() or None


def absolute_links(body: str, repo: str, ref: str) -> str:
    return _RELATIVE_LINK.sub(lambda m: f"](https://github.com/{repo}/blob/{ref}/{m[1].removeprefix('./')})", body)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version")
    parser.add_argument("--changelog", default="CHANGELOG.md")
    parser.add_argument("--repo", help="OWNER/NAME, to make relative links absolute (needs --ref)")
    parser.add_argument("--ref", help="the tag or commit the links point at")
    args = parser.parse_args(argv)
    if bool(args.repo) != bool(args.ref):
        parser.error("--repo and --ref go together")
    version = args.version.removeprefix("v")
    body = section(Path(args.changelog).read_text(encoding="utf-8"), version)
    if body is None:
        print(f"{args.changelog} has no non-empty '## {version} - <date>' section", file=sys.stderr)
        return 1
    if args.repo:
        body = absolute_links(body, args.repo, args.ref)
    print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
