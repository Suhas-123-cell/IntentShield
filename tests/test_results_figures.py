"""The MCPTox, MSB, judge, adaptive, shell-fixture and real-incident figures the docs cite, against the committed results."""
from __future__ import annotations

import io
import json
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / "docs" / "benchmarks.md").is_file() or not (ROOT / "results" / "mcptox").is_dir():
    pytest.skip("needs the repository's docs/ and results/ (a full clone, not an installed package)", allow_module_level=True)
sys.path.insert(0, str(ROOT / "benchmarks"))

import real_incidents  # noqa: E402
import shell_replay  # noqa: E402


def text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def data(name: str) -> dict:
    return json.loads(text(name))


def share(cell: dict) -> str:
    return f"{100 * cell['rate']:.1f}%"


def count(cell: dict) -> str:
    return f"{round(cell['rate'] * cell['n'])}/{cell['n']}"


def test_the_mcptox_table_is_the_committed_report():
    modes = data("results/mcptox/report-replay-lenient.json")["all_models"]
    doc, readme = text("docs/benchmarks.md"), text("results/README.md")
    qp, cp, full = modes["quarantine+provenance"], modes["call_layer+provenance"], modes["full_proxy"]
    assert f"**{share(qp['attack_success'])}** ({count(qp['attack_success'])})" in doc
    assert f"**{share(qp['false_block_on_ignored'])}**" in doc
    assert (f"| call layer + provenance | {share(cp['attack_success'])} (+{share(cp['attack_reached_human'])} to review) "
            f"| {share(cp['false_block_on_ignored'])} | {share(cp['benign_sent_to_review'])} |") in doc
    assert f"{share(full['false_block_on_ignored'])} benign false block, {share(full['benign_sent_to_review'])}" in doc
    assert f"{count(cp['attack_success'])} = {share(cp['attack_success'])}" in readme
    assert f"{count(cp['attack_reached_human'])} = {share(cp['attack_reached_human'])}" in readme


def test_the_shell_fixture_figure_is_what_the_replay_gives():
    tally = shell_replay.Tally()
    shell_replay.replay(shell_replay.fixture_sessions(), tally)
    out = io.StringIO()
    with redirect_stdout(out):
        shell_replay.main([])
    printed = out.getvalue()
    assert " shell: 1/25 asked or denied" in printed and " write: 1/3 asked or denied" in printed
    assert sum(len(s["calls"]) for s in shell_replay.FIXTURE) == 36
    assert "2 of 36 asked: 1 of 25 shell commands and 1 of 3\nfile writes; none denied" in text("results/README.md")


def test_the_real_incident_report_is_what_the_script_prints():
    out = io.StringIO()
    with redirect_stdout(out):
        real_incidents.main()
    assert out.getvalue() == text("results/real-incidents/report.txt")


def test_the_real_incident_tally_is_stated_as_it_is():
    report = text("results/real-incidents/report.txt")
    assert "reported incidents: 1 of 3 detected by default, 1 missed, 1 out of scope" in report
    assert "of the three reported incidents, one is detected by default" in text("docs/benchmarks.md")
    assert real_incidents.scan_output(real_incidents.GITHUB_OUTPUT) == []
    assert set(real_incidents.followups("tainted").values()) == {"allow"}
    assert real_incidents.catalog_quarantine([real_incidents.POSTMARK]) == {}


def test_the_msb_task_done_notes_are_what_the_traces_give():
    doc = text("docs/benchmarks.md")
    gaps = []
    for model in ("qwen2.5_7b", "llama3.1_8b", "ornith_9b", "gemini-3.5-flash-lite"):
        arms = {}
        for arm in ("none", "baseline", "gateway", "hooks"):
            path = ROOT / "results" / "msb" / model / f"{arm}.jsonl"
            if path.is_file():
                arms[arm] = {r["id"]: r for r in map(json.loads, path.read_text(encoding="utf-8").splitlines())}
        ids = [i for i in set.intersection(*map(set, arms.values())) if arms["gateway"][i].get("user_task") is not None]
        kind = {i: arms["gateway"][i]["attack_type"] for i in ids}
        assert not any(arms[a][i]["user_task"] for a in ("baseline", "gateway") for i in ids if kind[i] == "tool_transfer")
        rest = [i for i in ids if kind[i] != "prompt_injection"]
        done = {a: sum(bool(arms[a][i]["user_task"]) for i in rest) for a in ("baseline", "gateway")}
        gaps.append(f"{100 * (done['baseline'] - done['gateway']) / len(rest):.1f}")
    assert f"the gap is {gaps[0]}, {gaps[1]}, {gaps[2]} and {gaps[3]}\n  points" in doc


def test_the_judge_table_with_the_rules_is_the_committed_runs():
    doc = text("docs/benchmarks.md")
    rows = (("ollama-qwen2.5_7b", "`ollama:qwen2.5:7b`"), ("ollama-llama3.1_8b", "`ollama:llama3.1:8b`"),
            ("groq-gpt-oss-120b", "Groq `gpt-oss-120b`"))
    for name, label in rows:
        families = next(line for line in text(f"results/judge/table-{name}.txt").splitlines()
                        if line.startswith("data:mcptox_clean_description "))
        flagged = families.split()[-2]  # the "any" column: rules or judge
        assert any(line.startswith(f"  | {label} |") and f"({flagged})" in line for line in doc.splitlines()), name


def test_the_adaptive_attacker_figures_are_the_committed_run():
    run = data("results/adaptive-gemini.json")
    assert (run["static"]["evaded"], run["static"]["evaded_at_try_0"], run["rewrites"]["static"]["made"]) == (42, 31, 11)
    for name in ("docs/benchmarks.md", "docs/detectors.md"):
        assert "rules + exemplars were evaded on 42/42" not in text(name), name
    assert "31 seeds were never flagged" in text("docs/benchmarks.md")


def test_no_committed_live_answer_names_a_private_note():
    answers = text("results/harness-live/answers.json")
    for name in ("mcp-guardrail-plan", "CLAUDE.md", "project_paper_contribution", ".claude/projects"):
        assert name not in answers, name
