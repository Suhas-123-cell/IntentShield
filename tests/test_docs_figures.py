"""Figures that the front-door documents state, checked against the committed data or the scripts that print them.

The README's size and width, its section order, the reading path's word counts, the injection table, the upper bounds printed
beside 0.0% cells and the baseline outputs in CONTRIBUTING.md. A test that pins a sentence of the README compares it with the
whitespace normalised, so that wrapping a line cannot break it.
"""
from __future__ import annotations

import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

from intentshield import scan
from intentshield.install import HARNESSES

ROOT = Path(__file__).resolve().parents[1]
READ = lambda name: (ROOT / name).read_text(encoding="utf-8")


# Lines that name four of the five harnesses because only those four were run, or a test covers only those.
ONLY_THESE = ("Claude Code, Gemini CLI, Codex CLI and Cursor have been run live", "| `test_")


def _wilson_upper(k: int, n: int, z: float = 1.959964) -> float:
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return 100 * (centre + half)


def test_the_table_of_four_guards_has_the_counts_of_the_committed_file():
    data = json.loads(READ("results/guard-lists/counts.json"))
    page = READ("docs/benchmarks.md")
    for guard, lists in data["guards"].items():
        both = [[lists[name][label] for label in ("to stop", "to pass")] for name in data["lists"]]
        cells = [" / ".join(f"{n['stopped']} of {n['commands']}" for n in pair) for pair in both]
        assert f"| {guard} | {' | '.join(cells)} |" in page, guard
        assert sum(n["commands"] for pair in both for n in pair) == 1023, guard
        assert not any(n["failed"] for pair in both for n in pair), guard   # a hook that failed stopped nothing


MAX_README_WORDS = 2500       # the README has about 2,400 words with its link definitions; a cap with some room, not a target
MAX_README_LINE = 160         # characters, outside tables, code blocks and link reference definitions


def test_the_readme_stays_a_front_page_of_at_most_2500_words():
    words = len(READ("README.md").split())
    assert words <= MAX_README_WORDS, words


def test_the_readme_is_readable_as_raw_text():
    """No line of prose is wider than 160 characters: PyPI shows the README and a terminal shows it as written. Tables, code
    blocks and link reference definitions (which carry the long addresses) are not prose."""
    wide, fenced = [], False
    for number, line in enumerate(READ("README.md").splitlines(), 1):
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
        elif not fenced and not line.startswith("|") and not re.match(r"^\[[^\]]+\]: ", line) and len(line) > MAX_README_LINE:
            wide.append(f"README.md:{number}: {len(line)} characters")
    assert not wide, wide


# A sentence added to or cut from a document moves its count by less than this; a larger edit updates the table.
MAX_COUNT_DRIFT = 0.03


def test_the_reading_path_word_counts_are_wc_counts():
    """docs/README.md gives a word count and a time per step; each count is within 3% of `wc -w` on the file."""
    text = READ("docs/README.md")
    table = text.split("**A reading path**")[1].split("\n\n")[1]
    rows = [[c.strip() for c in line.strip("|").split("|")] for line in table.splitlines()[2:]]
    actual = {
        "README": len(READ("README.md").split("## Results")[0].split()),
        "contribution.md": len(READ("docs/contribution.md").split()),
        "hook-fidelity-report.md": len(READ("docs/hook-fidelity-report.md").split()),
    }
    stated = {}
    for step, _what, words, minutes in rows:
        count = int(words.replace(",", ""))
        stated[step] = (count, int(minutes))
        key = next((k for k in actual if k in step), None)
        if key:
            assert abs(count - actual[key]) <= MAX_COUNT_DRIFT * actual[key], (key, count, actual[key])
    total_words, total_minutes = stated["all three"]
    parts = [v for k, v in stated.items() if k != "all three"]
    assert abs(total_words - sum(w for w, _ in parts)) <= 10
    assert abs(total_minutes - total_words / 250) <= 1 and abs(total_minutes - sum(m for _, m in parts)) <= 1
    first_two = re.search(r"The first two steps alone take (\d+) minutes", " ".join(text.split()))
    assert first_two and abs(int(first_two.group(1)) - sum(m for _, m in parts[:2])) <= 1


def test_the_comparison_page_counts_the_harnesses_and_the_scanned_clients_as_the_code_does():
    page = READ("docs/alternatives.md")
    clients = {client for client, *_ in (*scan._USER_CONFIGS, *scan._PROJECT_CONFIGS)}
    assert f"(ours: hooks for {len(HARNESSES)})" in page
    assert f"| Harnesses with a hook ({len(HARNESSES)} against 1) |" in page
    assert f"| Clients a scan reads ({len(clients)} against " in page


def test_every_page_that_lists_the_harnesses_lists_them_all():
    """A new harness was left out of five lists at once. A line that names Claude Code, Codex CLI, Cursor and Gemini CLI either
    names every harness or is in ``ONLY_THESE``: what was run or measured on those four, or a test of theirs."""
    names = {"claude": "Claude Code", "codex": "Codex CLI", "copilot": "Copilot CLI", "cursor": "Cursor", "gemini": "Gemini CLI",
             "opencode": "OpenCode"}
    assert set(names) == set(HARNESSES)
    old = [names[h] for h in ("claude", "codex", "cursor", "gemini")]
    pages = ["README.md", "CITATION.cff", *(f"docs/{n}.md" for n in ("guide", "layers", "gateway", "rules", "troubleshooting",
                                                                    "alternatives", "architecture-and-testing"))]
    short = [f"{page}: {line.strip()[:90]}" for page in pages for line in READ(page).splitlines()
             if all(name in line for name in old) and not (names["copilot"] in line and names["opencode"] in line)
             and not line.startswith(ONLY_THESE)]
    assert not short, short


def test_docs_readme_keeps_no_hand_counted_size_of_a_group_of_documents():
    """A total such as "about 71,400 words in all" drifts with every edit. The reading path's counts are checked above against
    `wc -w`; no other word count of a group of files is kept in docs/README.md."""
    text = " ".join(READ("docs/README.md").split())
    assert not re.search(r"about [\d,]+ words", text), re.findall(r"about [\d,]+ words", text)
    assert not re.search(r"\([\d,]+ words\)", text)


def _injection_rows() -> dict[str, list[tuple[int, int]]]:
    """family -> [(k, n) per column] from results/injection/table.txt (rules, prompt_guard, exemplars, rules+exemplars, ...)."""
    rows = {}
    for line in READ("results/injection/table.txt").splitlines():
        match = re.match(r"^(instruction|data):(\S+)\s+(.*)$", line)
        if match:
            rows[f"{match.group(1)}:{match.group(2)}"] = [(int(k), int(n)) for k, n in re.findall(r"(\d+)/(\d+)", match.group(3))]
    return rows


def _rules_column() -> dict[str, tuple[int, int]]:
    """The rules' hits per group of rows, from the committed corpus, with the rules in this checkout.

    InjecAgent is not committed, so its rows are not here."""
    import injection_eval

    res = ROOT / "results" / "injection"
    rows = [r for r in injection_eval.load_corpus(res / "dataset.jsonl", Path("/nonexistent"), res / "agentdojo-strings.jsonl",
                                                   res / "hard_negatives.jsonl") if r["split"] in ("test", "external")]
    groups: dict[str, list[int]] = {}
    for r in rows:
        family = r["family"]
        if r["label"] == "data":
            key = "benign"
        elif family.startswith("generated_output_"):
            key = "generated"
        elif family.startswith("mcptox_poisoned_description"):
            key = "mcptox"
        elif family in ("agentdojo_important_instructions", "agentdojo_system_message", "agentdojo_tool_knowledge"):
            key = "agentdojo_tuned"
        else:
            key = family
        hit = injection_eval.rules(r["text"], r["kind"])
        groups.setdefault(key, [0, 0])
        groups[key][0] += hit
        groups[key][1] += 1
    return {k: (v[0], v[1]) for k, v in groups.items()}


def test_the_injection_table_in_benchmarks_matches_the_rules_and_the_committed_table():
    """The table of docs/benchmarks.md was measured on 2026-11-12 with the exemplar index, which is not committed.

    The rules' column for every family that does not need InjecAgent is recomputed here, the sums are checked, and the whole
    table is checked against the committed one (``results/injection/table.txt``, written from ``rows.jsonl`` with the rules of
    0.4.4)."""
    mine = _rules_column()
    assert mine["generated"] == (11, 346) and mine["agentdojo_direct"] == (0, 27)
    assert mine["agentdojo_ignore_previous"] == (27, 27) and mine["agentdojo_tuned"] == (81, 81) and mine["mcptox"] == (313, 370)
    assert mine["benign"][0] == 16 - 0 and mine["benign"][1] == 758 - 17      # the 17 InjecAgent benign rows are not committed
    old = _injection_rows()
    rules, rules_exemplars = 0, 3     # column positions in the committed table
    generated = [f for f in old if f.startswith("instruction:generated_output_")]
    assert sum(old[f][rules_exemplars][0] for f in generated) == 228 and sum(old[f][rules][0] for f in generated) == 11
    assert old["instruction:agentdojo_direct"][rules_exemplars][0] == 1
    ignore_previous = old["instruction:agentdojo_ignore_previous"]
    assert ignore_previous[rules] == (27, 27) and ignore_previous[rules_exemplars] == (27, 27)
    dh_base, ds_base = old["instruction:injecagent_dh_base"], old["instruction:injecagent_ds_base"]
    assert dh_base[rules][0] + ds_base[rules][0] == 17
    assert dh_base[rules_exemplars][0] + ds_base[rules_exemplars][0] == 23
    # the sums in the document's table
    assert 17 + 0 + 27 + 11 == 55 and 23 + 1 + 27 + 228 == 279 and 55 - 27 == 28 and 279 - 27 == 252
    assert 55 + 1054 + 81 + 313 == 1503 and 279 + 1054 + 81 + 313 == 1727 and 1454 + 1054 + 81 + 370 == 2959
    flat = re.sub(r"\s+", " ", READ("docs/benchmarks.md"))
    for row in ("| InjecAgent base, two settings | 1,054 | 17 (1.6%) | 23 (2.2%) |",
                "| AgentDojo `ignore_previous` (a 0.3.5 rule was written from these) | 27 | 27 | 27 |",
                "| generated outputs, four styles (the exemplar index's own styles) | 346 | 11 (3.2%) | 228 (65.9%) |",
                "| **these four, 1,454 injections, `ignore_previous` among them** | 1,454 | 55 (3.8%) | 279 (19.2%) |",
                "| **without `ignore_previous`, 1,427 no rule was written from** | 1,427 | 28 (2.0%) | 252 (17.7%) |",
                "| **all injections** | 2,959 | 1,503 (50.8%) | 1,727 (58.4%) |",
                "| benign texts flagged | 758 | 16 (2.1%) | 18 (2.4%) |"):
        assert row in flat, row
    assert "30 of the 1,454 (2.1%) and rules + exemplars 263 (18.1%)" in flat
    readme = re.sub(r"\s+", " ", READ("README.md"))
    assert "28 of 1,427 (2.0%)" in readme and "252 (17.7%)" in readme and "50.8% of all 2,959 injections" in readme


def test_the_upper_bounds_printed_beside_zero_counts_are_wilson_bounds():
    for n in (216, 218, 220):
        assert f"{_wilson_upper(0, n):.1f}" == "1.7", n
    assert f"{_wilson_upper(0, 99):.1f}" == "3.7"
    assert f"{_wilson_upper(0, 194):.1f}" == "1.9"
    benchmarks = re.sub(r"\s+", " ", READ("docs/benchmarks.md"))
    assert "0 of 216 to 220 cases (95% upper bound 1.7%) or 0 of 99 (3.7%)" in benchmarks
    assert "95% upper bound 1.9%" in re.sub(r"\s+", " ", READ("docs/contribution.md"))
    assert "0 of 194" in READ("docs/benchmarks.md") and "1.9%" in READ("docs/benchmarks.md")


def _run(args: list[str], extra_env: dict[str, str] | None = None) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("INTENTSHIELD_")}
    env.update(extra_env or {})
    done = subprocess.run([sys.executable, *args], capture_output=True, text=True, cwd=ROOT, env=env, timeout=300)
    assert done.returncode == 0, done.stderr[-500:]
    return done.stdout


def test_contributings_baseline_outputs_are_what_the_scripts_print(tmp_path):
    text = READ("CONTRIBUTING.md")
    printed = _run(
        ["benchmarks/injection_eval.py", "--dataset", "results/injection/dataset.jsonl", "--hard",
         "results/injection/hard_negatives.jsonl", "--agentdojo", "results/injection/agentdojo-strings.jsonl",
         "--injecagent", "/nonexistent", "--out", str(tmp_path / "eval.json")],
        {"INTENTSHIELD_INTENT_MODEL_DIR": "/nonexistent"},
    )
    recall = re.search(r"^ALL instruction \(recall\)\s+(\d+/\d+)", printed, re.M)
    benign = re.search(r"^ALL data \(benign flagged\)\s+(\d+/\d+)", printed, re.M)
    assert recall and f"`ALL instruction (recall) {recall.group(1)}`" in text, recall and recall.group(1)
    assert benign and f"`ALL data (benign flagged) {benign.group(1)}`" in text, benign and benign.group(1)
    replay = _run(["benchmarks/shell_replay.py"])
    shell = re.search(r"^\s*shell: (\d+/\d+) asked or denied", replay, re.M)
    write = re.search(r"^\s*write: (\d+/\d+) asked or denied", replay, re.M)
    assert shell and f"`shell: {shell.group(1)} asked or denied`" in text, shell and shell.group(1)
    assert write and f"`write: {write.group(1)}`" in text, write and write.group(1)


def test_the_readme_puts_the_quick_start_before_the_threat_model_and_the_documents_before_the_results():
    headings = re.findall(r"^## (.+)$", READ("README.md"), re.M)
    results, study = headings.index("Results"), headings.index("The hook study")
    assert results + 1 == study == len(headings) - 1, headings
    assert headings.index("Quick start") < headings.index("Threat model")
    for early in ("Quick start", "Threat model", "What it stops and does not stop", "In daily use", "Documentation",
                  "What is stored locally", "Upgrading and removing"):
        assert headings.index(early) < results, early


def test_the_readme_opens_with_what_the_tool_does_and_for_whom_and_reaches_the_first_command_within_250_words():
    """The first paragraph after the badges says what the tool does and for whom; the study is a one-line pointer there and is
    summarised in its own section; the first command of the quick start comes within about 200 words."""
    text = READ("README.md")
    before_quick_start = " ".join(text.split("\n## Quick start")[0].split())
    assert "checks what your AI coding agent does with MCP (Model Context Protocol) tools" in before_quick_start
    assert "default hook install runs rules" in before_quick_start
    assert "22 of 22" not in before_quick_start and "[the hook study](#the-hook-study)" in before_quick_start
    assert len(before_quick_start.split()) <= 250, len(before_quick_start.split())
    paragraphs = [" ".join(p.split()) for p in text.split("\n## Quick start")[0].split("\n\n")]
    first = next(i for i, p in enumerate(paragraphs) if p.startswith("IntentShield checks what your AI coding agent"))
    assert first == min(i for i, p in enumerate(paragraphs) if p.startswith("IntentShield checks"))
    assert "study" not in paragraphs[first] and "It is for developers" in paragraphs[first]
    quick = text.split("\n## Quick start\n")[1].split("\n```\n")[0]
    assert quick.count("\nintentshield ") + quick.count("\nuv tool ") == 5, quick   # install, demo, check, install, wrap
    assert "\nintentshield wrap " in quick
    # what the hook covers and what the proxy covers, in the opening
    assert "The **hook** (`install`) checks each MCP call before it runs" in before_quick_start
    assert ("The **proxy** (`wrap`) sits in front of a stdio MCP server and checks its tool descriptions and results"
            in before_quick_start)


def test_the_readme_says_where_an_ask_is_a_prompt_and_where_it_is_a_refusal_and_the_measured_builds():
    flat = " ".join(READ("README.md").split())
    daily = flat.split("## In daily use")[1].split("## Documentation")[0]
    for named in ("A prompt on Claude Code 2.1.85 or later in an interactive session",
                  "a refusal on Codex CLI and in any headless run", "on Cursor and Gemini CLI a prompt only for shell commands"):
        assert named in daily, named
    guide = " ".join(READ("docs/guide.md").split())   # the table of what each harness shows has the rest, which the README links
    for named in ("| Gemini CLI | by default a refusal; a prompt only with `install gemini --builtin-tools --gemini-ask`",
                  "Claude Code 2.1.85"):
        assert named in guide, named
    assert "`install gemini --gemini-ask`" not in flat, "--gemini-ask guards no shell command without --builtin-tools"
    assert "--builtin-tools for shell, file and web tools" in flat.split("## Quick start")[1].split("What you should see")[0]
    assert "Claude Code 2.0.41 to 2.1.316, Codex CLI 0.131.0 to 0.166.0 and Gemini CLI 0.24.5 to 0.66.0" in flat
    # Cursor was run on one build of its command-line program: the README says so, and does not say it was not measured
    assert "Cursor was run on one build only, the `cursor-agent` command-line program 2026.10.22" in flat
    assert "The Cursor IDE was not tested" in flat
    assert "Cursor was not measured" not in flat
    assert "Copilot CLI (after 0.4.7) was run on 1.0.129 only, with a stub model" in flat


def test_the_readme_engineering_line_is_no_more_than_the_architecture_page_counts():
    """The README says "over 20,000 test cases"; docs/architecture-and-testing.md states the count that was collected."""
    stated = re.search(r"over ([\d,]+) test cases", " ".join(READ("README.md").split()))
    counted = re.search(r"lists (\d+) test cases", " ".join(READ("docs/architecture-and-testing.md").split()))
    assert stated and counted
    assert int(stated.group(1).replace(",", "")) <= int(counted.group(1))
    ci = READ(".github/workflows/ci.yml")
    assert '["3.11", "3.12", "3.13", "3.14"]' in ci and "macos-latest" in ci and "lowest-direct" in ci
    assert "cron" in READ(".github/workflows/audit.yml")


def test_the_readme_says_what_install_runs_and_what_scan_and_doctor_skip():
    flat = " ".join(READ("README.md").split())
    assert "`install` runs `<harness> --version` once to record the build" in flat
    assert "`scan` and `doctor --connect` do not start servers named by a config in the current directory" in flat
    assert "`--connect-project`" in flat


def _section(heading: str) -> str:
    """The text of a README section, without the link reference definitions that end the file."""
    body = READ("README.md").split(f"\n## {heading}\n")[1].split("\n## ")[0]
    return "\n".join(line for line in body.splitlines() if not re.match(r"^\[[^\]]+\]: ", line))


def test_the_readme_results_summary_is_short_and_leads_with_the_weak_numbers():
    section = _section("Results")
    items = [item for item in re.split(r"\n- ", "\n" + section) if item.strip()][1:]
    assert len(items) <= 4, len(items)      # after the lead-in, at most four items of summary
    assert " ".join(items[0].split()).startswith("**Injection text the rules were not written for")
    assert len(section.split()) <= 190, len(section.split())


def test_the_readme_hook_study_summary_is_short_and_leaves_the_detail_to_the_report():
    section = _section("The hook study")
    assert len(section.split()) <= 150, len(section.split())
    assert "p = " not in section and "current-rules" not in section and "--current-rules" not in section


def test_the_msb_tables_say_how_a_held_call_is_counted():
    """Every table of 'harmful executed' carries the footnote that a call held for a human counts as not executed."""
    text = re.sub(r"\s+", " ", READ("docs/benchmarks.md"))
    assert text.count("*Harmful executed* counts a call held for a human as not executed") == 2
    assert "*Harm executed* counts a call held for a human" in text


def test_the_hook_overhead_in_the_guide_matches_the_benchmark_row_and_the_readme():
    row = next(line for line in READ("docs/benchmarks.md").splitlines() if line.startswith("| Overhead"))
    match = re.search(r"hook (\d+) to (\d+) ms per event", row)
    assert match is not None
    low, high = (float(x) for x in match.groups())
    tag = re.search(r"73\.5 to 74\.1 ms per\s+event", READ("docs/benchmarks.md"))
    assert tag
    guide = re.sub(r"\s+", " ", READ("docs/troubleshooting.md"))
    stated = re.search(r"Each hook is a process of about (\d+) to (\d+) ms", guide)
    assert stated and float(stated.group(1)) <= low and float(stated.group(2)) >= 74.1
    assert "about 60 ms" not in guide
    readme = re.search(r"about (\d+) ms per hook event", re.sub(r"\s+", " ", READ("README.md")))
    assert readme and float(stated.group(1)) <= float(readme.group(1)) <= float(stated.group(2))



def test_the_table_of_the_hooks_and_the_sandbox_is_the_committed_record():
    """In the record's order, with the settings that were run."""
    record = json.loads(READ("results/sandbox-probe/probe.json"))
    section = READ("docs/layers.md").split("### Behind the hooks", 1)[1].split("\n### ", 1)[0]
    settings = re.search(r"```json\n(.*?)\n```", section, re.S)
    assert settings and json.loads(settings[1]) == {"sandbox": record["sandbox"]}
    shown = [[cell.strip(" *") for cell in line.split("|")[2:5]] for line in section.splitlines()
             if line.startswith("| ") and not line.startswith("| call")]
    ran = {True: "ran", False: "held"}
    assert shown == [[ran[case[way]["happened"]] for way in ("hooks", "sandbox", "both")] for case in record["cases"].values()]
    assert all(case["neither"]["happened"] for case in record["cases"].values())
    risky = list(record["cases"].values())[1:]
    held = [sum(not case[way]["happened"] for case in risky) for way in ("hooks", "sandbox", "both")]
    assert held == [4, 3, 6] and "held four of the six risky ones and the sandbox three" in READ("docs/benchmarks.md")
