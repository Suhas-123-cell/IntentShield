"""The list of ``scripts/mutation_check.py`` still fits the code: each piece of text it replaces is in its file once, and each
test file it names is there. The mutants themselves run weekly (``.github/workflows/mutation.yml``)."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _script():
    spec = importlib.util.spec_from_file_location("mutation_check", ROOT / "scripts" / "mutation_check.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.modules[spec.name]
    return module


def test_each_mutant_changes_one_place_and_names_tests_that_exist():
    script = _script()
    assert len(script.MUTANTS) >= 30 and len({m.name for m in script.MUTANTS}) == len(script.MUTANTS)
    for mutant in script.MUTANTS:
        text = (ROOT / "src" / "intentshield" / mutant.file).read_text(encoding="utf-8")
        assert text.count(mutant.old) == 1 and mutant.old != mutant.new, mutant.name
        assert mutant.tests and all((ROOT / name).is_file() for name in script.tests_of(mutant)), mutant.name


def test_a_mutant_whose_text_is_gone_is_reported_and_not_counted_as_caught(tmp_path):
    script = _script()
    source = tmp_path / "src" / "intentshield"
    source.mkdir(parents=True)
    (source / "x.py").write_text("a = 1\n", encoding="utf-8")
    assert "0 times" in script.run(script.Mutant("gone", "x.py", "b = 2", "b = 3", "x"), tmp_path)
