"""Runs one part of the test files and says on the run's page which tests failed and why: windows_tests.py PART PARTS.

The logs of a run can be read only by someone who is logged in; its notes (annotations) can be read by all. GitHub keeps ten
warnings and ten notices of a step and cuts each at 4,096 characters, so failures at the same place are one line, and many lines
go into one note.
"""
from __future__ import annotations

import collections
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

NOTE_CHARS, NOTES = 3_800, 19
_PLACE = re.compile(r"^(?:[A-Za-z]:)?([\w./\\-]+\.py:\d+): ", re.M)   # with a drive after a test changed the directory
sys.path.insert(0, "tests")


def part_of(files: list[Path], part: int, parts: int) -> list[Path]:
    """The files of one part, so that the parts have about the same size."""
    sizes, groups = [0] * parts, [list[Path]() for _ in range(parts)]
    for file in sorted(files, key=lambda f: (-f.stat().st_size, f.name)):
        least = sizes.index(min(sizes))
        sizes[least] += file.stat().st_size
        groups[least].append(file)
    return sorted(groups[part - 1])


def failures(report: ET.Element) -> list[str]:
    """One line for each place in the code: how many tests failed there, the first three of their different messages."""
    seen: dict[str, dict[str, str]] = collections.defaultdict(dict)
    count: collections.Counter[str] = collections.Counter()
    for case in report.iter("testcase"):
        for result in (*case.findall("failure"), *case.findall("error")):
            places = _PLACE.findall(result.text or "")
            place = " < ".join(places[:-3:-1]) or str(case.get("name", "?")).partition("[")[0]
            message = " ".join((result.get("message") or "").split())[:260]
            seen[place].setdefault(message, f"{case.get('classname', '').removeprefix('tests.')}::{case.get('name')}"[:140])
            count[place] += 1
    return [f"{n}x {place}" + "".join(f" || {test} | {message}" for message, test in list(seen[place].items())[:3])
            for place, n in count.most_common()]


def note(kind: str, title: str, text: str) -> None:
    print(f"::{kind} title={title}::" + text.replace("%", "%25").replace("\r", "").replace("\n", "%0A"))


def main(part: int, parts: int) -> int:
    log, xml = Path("tests.log"), Path("tests.xml")
    from conftest import collect_ignore_glob  # pytest leaves these out only of a directory, not when they are named

    files = part_of([f for f in Path("tests").rglob("test_*.py") if not any(map(f.match, collect_ignore_glob))], part, parts)
    with log.open("w", encoding="utf-8") as out:
        code = subprocess.run([sys.executable, "-m", "pytest", "-q", "--tb=short", f"--junitxml={xml}",
                               "--continue-on-collection-errors", *map(str, files)], stdout=out, stderr=subprocess.STDOUT,
                              env={**os.environ, "PYTHONUTF8": "1"}, check=False).returncode
    name = f"Tests on {sys.platform}, part {part} of {parts}"
    if not xml.exists():
        note("error", name, "pytest wrote no report:\n" + log.read_text(encoding="utf-8", errors="replace")[-NOTE_CHARS:])
        return code or 1
    report = ET.parse(xml).getroot()
    suite = report if report.tag == "testsuite" else report[0]
    note("notice", name, ", ".join(f"{suite.get(k)} {k}" for k in ("tests", "failures", "errors", "skipped", "time")))
    text, sent = "", 0
    for line in [*failures(report), ""]:
        if text and (not line or len(text) + len(line) > NOTE_CHARS):
            if sent < NOTES:
                note("warning" if sent < 10 else "notice", f"{name}: failures {sent + 1}", text)
            text, sent = "", sent + 1
        text += line + "\n"
    if sent > NOTES:
        print(f"{sent - NOTES} more notes were left out")
    return code


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]), int(sys.argv[2])))
