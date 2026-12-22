"""``benchmarks/infra_ask_rate.py``: what it takes for a command line, and the published figures against the committed rows."""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "benchmarks"))

import infra_ask_rate as rate  # noqa: E402


def test_a_makefile_gives_its_recipe_lines_with_the_variables_as_words():
    text = ("up: build\n\t@$(KUBECTL) apply -f a.yaml \\\n\t  --wait\n\n"
            "NAME = kubectl delete ns x\ndown:\n\t-docker rm $$ID\n")
    assert list(rate.makefile(text)) == ["kubectl apply -f a.yaml --wait", "docker rm $ID"]


def test_a_workflow_gives_the_lines_of_its_run_steps():
    text = ("jobs:\n  a:\n    steps:\n      - run: helm list -n ${{ env.NS }}\n      - name: b\n        run: |\n"
            "          kubectl get pods\n          docker ps\n        env:\n          X: kubectl delete ns y\n")
    assert list(rate.workflow(text)) == ["helm list -n value", "kubectl get pods", "docker ps"]


def test_a_page_gives_its_shell_blocks_and_of_a_console_block_only_what_is_typed():
    text = ("```console\n$ docker ps\nCONTAINER ID\n```\n\n```yaml\nrun: kubectl delete ns a\n```\n\n"
            "```sh\n# a note\nhelm list\n```\n")
    assert list(rate.markdown(text)) == ["docker ps", "# a note", "helm list"]


def test_a_line_is_kept_for_a_covered_program_and_held_text_is_the_only_text_recorded(tmp_path):
    page = tmp_path / "owner_project" / "README.md"
    page.parent.mkdir()
    page.write_text("```sh\nls\nkubectl get pods\nsudo kubectl delete namespace a\nkubectl get pods\n```\n", encoding="utf-8")
    kept, held = rate.collect(tmp_path)
    assert (kept["decision"], "command" in kept) == ("allow", False)
    assert (held["repo"], held["decision"], held["without_rules"]) == ("owner/project", "ask", "allow")
    assert held["command"] == "sudo kubectl delete namespace a"


def test_the_published_figures_are_those_of_the_committed_rows():
    results = ROOT / "results" / "infra-asks"
    rows = [json.loads(line) for line in (results / "rows.jsonl").read_text(encoding="utf-8").splitlines()]
    assert rate.table(rows) + "\n" == (results / "table.txt").read_text(encoding="utf-8")
    asked = [r for r in rows if r["decision"] == "ask" and r["without_rules"] == "allow"]
    projects = len((results / "repos.txt").read_text(encoding="utf-8").splitlines())
    first, second, third = Counter(r["repo"] for r in asked).most_common(3)
    page = " ".join((ROOT / "docs" / "benchmarks.md").read_text(encoding="utf-8").split())
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    share = f"{len(asked) / len(rows):.1%}"
    assert f"read {len(rows):,} command lines that {projects} public projects" in page
    assert f"asked about {len(asked)} lines ({share})" in page
    assert f"{len(asked)} of {len(rows):,} command lines ({share}) from {projects} public projects" in readme
    assert first[1] + second[1] + third[1] > len(asked) / 2, "the page says that three projects give more than half of the asks"
    assert f"held {sum(r['without_rules'] != 'allow' for r in rows)} more" in page
    assert re.search(r"`kubectl delete` (\d+) times", page)[1] == str(sum("kubectl delete" in r["reason"] for r in asked))  # type: ignore[index]


def test_the_committed_verdicts_are_those_of_the_rules_now():
    text = (ROOT / "results" / "infra-asks" / "rows.jsonl").read_text(encoding="utf-8")
    held = [r for r in map(json.loads, text.splitlines()) if "command" in r]
    now = [rate.assess_shell(r["command"], "", cwd="/work/project", infra_rules=True) for r in held]
    moved = [r["command"] for r, hit in zip(held, now) if (hit.decision if hit else "allow") != r["decision"]]
    assert held and not moved, "run benchmarks/infra_ask_rate.py again and correct docs/benchmarks.md and README.md"
