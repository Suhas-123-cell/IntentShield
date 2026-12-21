"""The dependency audit gate (.github/scripts/audit_gate.py): only an advisory with a fixed version fails the run."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "audit_gate.py"
spec = importlib.util.spec_from_file_location("audit_gate", SCRIPT)
assert spec and spec.loader
audit_gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit_gate)


def _report(tmp_path: Path, vulns: list[dict[str, object]]) -> str:
    path = tmp_path / "audit.json"
    path.write_text(json.dumps({"dependencies": [
        {"name": "clean", "version": "1.0", "vulns": []},
        {"name": "skipped", "version": "2.0"},  # pip-audit leaves out "vulns" for a package it could not look up
        {"name": "pkg", "version": "1.2.3", "vulns": vulns},
    ]}), encoding="utf-8")
    return str(path)


def test_no_advisory_passes(tmp_path, capsys):
    assert audit_gate.main(_report(tmp_path, [])) == 0
    assert capsys.readouterr().out == ""


def test_an_advisory_without_a_fix_is_printed_and_passes(tmp_path, capsys):
    assert audit_gate.main(_report(tmp_path, [{"id": "GHSA-0000-0000-0001", "fix_versions": []}])) == 0
    assert capsys.readouterr().out == "no fix available, not failing: pkg 1.2.3: GHSA-0000-0000-0001 (fixed in no release yet)\n"


def test_an_advisory_with_a_fix_fails(tmp_path, capsys):
    vulns: list[dict[str, object]] = [{"id": "GHSA-0000-0000-0001", "fix_versions": []},
                                      {"id": "PYSEC-0000-2", "fix_versions": ["1.2.4", "1.3.0"]}]
    assert audit_gate.main(_report(tmp_path, vulns)) == 1
    assert capsys.readouterr().out.splitlines() == [
        "no fix available, not failing: pkg 1.2.3: GHSA-0000-0000-0001 (fixed in no release yet)",
        "fix available, update uv.lock: pkg 1.2.3: PYSEC-0000-2 (fixed in 1.2.4, 1.3.0)",
    ]
