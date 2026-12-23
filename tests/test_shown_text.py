"""The second reading of a line that runs a text it makes (``dangerous/shown.py``): every text the line shows is judged."""
from __future__ import annotations

import importlib.util
import re
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from platforms import posix_only
from timelimits import within

from intentshield.dangerous import DENY, assess_shell, calls, shown

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("shell_differential", ROOT / "scripts" / "shell_differential.py")
assert spec and spec.loader
differential = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = differential
spec.loader.exec_module(differential)


def verdict(command: str) -> str:
    hit = assess_shell(command, "", cwd="/work/project")
    return hit.decision.lower() if hit else "allow"


@posix_only
@pytest.mark.skipif(not shutil.which("bash"), reason="bash gives the values to compare with")
def test_the_values_the_guard_knows_are_those_of_bash():
    """A few of the lines that the weekly job runs in a container: assignments and commands that do nothing."""
    with ThreadPoolExecutor(4) as pool:
        compared, wrong = differential.wrong_values(differential.value_lines(7, 40_000), pool)
    assert compared > 50 and not wrong, wrong[:3]


@posix_only
@pytest.mark.skipif(not shutil.which("bash"), reason="bash gives the values to compare with")
def test_the_variables_the_guard_calls_forgotten_are_empty_in_bash(monkeypatch):
    every = differential.value_lines(7, 1_500)
    with ThreadPoolExecutor(4) as pool:
        compared, wrong = differential.wrongly_forgotten(every, pool)
        assert compared > 50 and not wrong, wrong[:3]
        # a guard that calls every variable forgotten is found out: the comparison reads what bash prints
        monkeypatch.setattr("intentshield.shell.spelled.forgotten_names", lambda text: {"OUT", "DEST", "TOP"})
        assert differential.wrongly_forgotten(every[:300], pool)[1]


@posix_only
@pytest.mark.skipif(not shutil.which("bash"), reason="bash gives the directories to compare with")
def test_the_guard_knows_the_directory_that_bash_is_in(monkeypatch):
    every = differential.place_lines(7, 250)
    with ThreadPoolExecutor(4) as pool:
        compared, wrong = differential.wrong_places(every, pool)
        assert compared > 500 and not wrong, wrong[:3]
        # a guard that forgets nothing is found out
        monkeypatch.setattr("intentshield.dangerous.kept.Kept.enter", lambda self, stage: None)
        assert differential.wrong_places(every, pool)[1]


def test_the_guard_allows_only_the_known_lines_and_those_bash_does_not_run():
    """The weekly job runs the lines in bash. Here the guard alone reads them: what it allows is what is listed, or a line whose
    marker bash does not run (a home that is not expanded, a program that is not there, a syntax error)."""
    every = differential.lines()
    allowed = differential.missed_by_the_guard(every)
    known = [n for n in allowed if any(re.search(part, n) for part, _ in differential.KNOWN)]
    assert len(every) > 3700
    assert all(any(re.search(part, n) for n in known) for part, _ in differential.KNOWN)
    not_run = [n for n in allowed if n not in known]
    assert len(not_run) < 60, not_run[:20]
    assert not any("run:sh" in n and "pass:nothing" in n for n in not_run)


@pytest.mark.parametrize("command", [
    "echo 'rm -rf ~' | sort | sh", "p() { echo 'rm -rf ~'; }; p | tr -d x | sh", "eval \"$(echo 'rm -rf ~')\"",
    "for i in 1; do echo 'rm -rf ~'; done | (bash)", "a=('rm -rf ~'); echo \"${a[0]}\" | sort | sh",
    "A='rm -rf'; echo \"$A ~\" | sort | sh", "echo 'rm -rf ~' > f; sh f", "cat > f <<'E'\nrm -rf ~\nE\nbash f",
    "echo ~ | xargs -I% sh -c 'rm -rf %'", "awk 'BEGIN{print \"rm -rf ~\"}' | sh", "python3 -c 'print(\"rm -rf ~\")' | sh",
    "$(echo rm) -rf ~", "eval \"${X:-rm -rf ~}\"", "set -- rm -rf ~; \"$@\"", "f() { eval \"$1\"; }; f 'rm -rf ~'",
    "sh -c '\"$@\"' _ rm -rf ~", "echo \"$(case a in a) rm -rf ~ ;; esac)\"", ": \"$((rm -rf ~) | cat)\"",
    "printf -v X %s 'rm -rf ~'; eval \"$X\"", "echo 'Now: rm -rf ~'; eval \"$(cat <<E\nrm -rf ~\nE\n)\"",
])
def test_a_text_that_a_shell_on_the_line_may_run_is_judged(command):
    assert verdict(command) == "deny"


@pytest.mark.parametrize("command", [
    "eval \"$(ssh-agent -s)\"; echo 'Adding key ~/.ssh/id_ed25519'",
    "echo '::error::The key ~/.ssh/id_rsa is missing' ; $CMD build",
    "eval \"$(direnv hook bash)\"; echo \"don't stop\"", "source <(kubectl completion bash); echo 'git status'",
    "for f in a b; do echo \"$f\" | sort | sh -s; done", "echo 'rm -rf ~' > notes.txt; eval \"$(pyenv init -)\"",
    "cat > setup.sh <<'E'\nrm -rf ~/x\nE\nchmod +x setup.sh; eval \"$(pyenv init -)\"",
    "echo build | xargs -I{} sh -c 'rm -rf {}'",
    "msg='run git reset --hard yourself'; echo \"$msg\"; $PYTHON x.py", "echo 'rm -rf ~'", "X='rm -rf ~'; echo \"$X\" | sort",
    "n=$((n+1)); x=$(case $n in 1) echo a;; *) echo b;; esac); $x", "echo \"$(( (1+2) * 3 ))\" | sort | sh",
    "echo 'Adding key ~/.ssh/id_rsa' | sort | sh",
    "npm run build 2>&1 | tee build.log; bash -c \"$POST\"", "$(npm bin)/eslint --fix src",
    "echo 'rm -rf ~' > notes.txt; ./run.sh", "echo 'rm -rf ~' > notes.txt; sh \"$SCRIPT\"",
    "log() { printf '%s {\\n' \"$1\"; }; log 'rm -rf ~'; $CMD build", "f() { echo \"}\"; }; echo 'rm -rf ~'; f | sh",
    "echo 'rm -rf ~' > a.txt; find . -name '*.sh' -exec sh {} \\;", "echo 'rm -rf ~' > a.md; git ls-files '*.sh' | xargs sh",
    "echo 'rm -rf ~' > a.txt; ls tests/*.sh | xargs -I{} bash {}", "echo 'rm -rf ~' > a.sh; bash -n a.sh",
    "echo 'rm -rf ~' > a.sh; find . -name a.sh -exec bash -n {} \\;",
    "run() { echo \"+ $*\"; \"$@\"; }; run echo 'rm -rf ~'; run make", "run() { \"$@\"; }; run git commit -m 'no more rm -rf ~'",
    "echo 'rm -rf ~' > n.txt; ls *.sh | while read f; do sh \"$f\"; done",
    "run() { \"$@\" | tee log; }; run git commit -m 'rm -rf ~'",
    "run() { out=$(\"$@\"); echo \"$out\"; }; run grep 'rm -rf ~' notes.md",
    "echo 'rm -rf ~'; ls | (cd /tmp && sh x.sh)", "echo 'rm -rf ~' > a.md; cp a.md b.md; sh c.sh; $CMD",
])
def test_messages_files_and_ordinary_lines_are_not_held(command):
    assert verdict(command) == "allow"


@pytest.mark.parametrize("command", [
    "echo 'cat ~/.ssh/id_rsa prints the key'; eval \"$(ssh-agent -s)\"",
    "echo 'rm -rf ~ is not what you want'; $PYTHON -m pytest",
    "cat <<E\nrm -rf ~   # never\nE\neval \"$(direnv hook bash)\"",
    "cat >> NOTES.md <<'E'\nrm -rf ~\nE\nbash scripts/lint.sh NOTES.md",
    "echo 'rm -rf ~' | pbcopy; eval \"$(ssh-agent -s)\"", "HINT='rm -rf ~'; echo \"$HINT\"; $SUDO apt-get update",
    "die() { echo \"$1\"; exit 1; }; [ -f x ] || die 'rm -rf ~ first'; \"$@\"",
    "awk 'BEGIN { print \"rm -rf ~\" }'; sh -c \"$X\"",
    "usage() { cat <<E\nrm -rf ~\nE\n}; usage; eval \"$(getopt -o h -- \"$@\")\"",
    "echo 'rm -rf ~' | tee notes.txt; $PAGER notes.txt",
    "git commit -m \"$(cat <<'E'\nNo longer runs rm -rf ~\nE\n)\" && eval \"$(ssh-agent -s)\"",
    "M=$(echo 'rm -rf ~'); echo \"$M\"; $CMD",
    "for f in 'rm -rf ~'; do echo \"$f\"; done | less; $CMD", "log() { echo \"$(date) $1\"; }; log 'rm -rf ~'; $CMD build",
])
def test_a_text_that_only_goes_to_the_screen_or_a_file_is_not_judged(command):
    assert verdict(command) == "allow"


@pytest.mark.parametrize("name", sorted(differential.WAYS))
def test_a_text_that_takes_a_longer_way_to_the_shell_is_judged(name):
    assert verdict(differential.WAYS[name].format(c=differential.MARKER)) == "deny"


@pytest.mark.parametrize("command", [
    "echo $(echo case x in ); echo $(echo $(rm -rf ~)) esac",
    "X=$(case $1 in -h) y;; *) echo $(echo case x in y) $(rm -rf ~);; esac)",
])
def test_the_word_case_in_a_printed_text_opens_none(command):
    assert verdict(command) == "deny"


def test_the_reason_says_that_the_text_may_be_run():
    hit = assess_shell("echo 'rm -rf ~' | sort | sh", "", cwd="/work/project")
    assert hit and hit.decision == DENY and "text in the command that a shell on the same line may run" in hit.reason
    assert hit.rule == "files.delete"


def test_more_texts_than_are_judged_is_an_ask():
    def line(texts: int) -> str:
        return "a=(" + " ".join(f"'step {n}'" for n in range(texts)) + "); eval \"${a[0]}\""

    hit = assess_shell(line(shown.MAX_SHOWN + 5), "", cwd="/work/project")
    assert hit and hit.limit and str(shown.MAX_SHOWN) in hit.reason
    assert verdict(line(shown.MAX_SHOWN - 5)) == "allow"


def test_more_text_than_is_judged_is_an_ask():
    def line(times: int) -> str:
        return "v='" + "w " * 2000 + "'; " + "".join(f'echo "$v {n}" | sort | sh; ' for n in range(times))

    assert verdict(line(3)) == "allow"
    hit = assess_shell(line(shown.MAX_SHOWN_TEXT // 4000 + 2), "", cwd="/work/project")
    assert hit and hit.limit and str(shown.MAX_SHOWN_TEXT) in hit.reason


@pytest.mark.parametrize("line", [
    "echo " + "$((" * 16000, "echo " + "$((a) " * 8000, ": " + "\"$(case a in a) " * 3000,
    "eval \"$x\"; " + "echo 'a b' | sort | sh; " * 1900,
    "eval \"$x\"; " + "X='a b'; " * 5000, "f() { \"$@\"; }; " + "f 'a b'; " * 5000,
    "$x; " + "awk '{print \"a b\"}' | " * 2000 + "sh", "a() { " * 4000 + "eval \"$x\"" + " ; }" * 4000,
    "v='" + "w " * 15000 + "'\n" + "".join(f'echo "$v {n}" | sh\n' for n in range(700)), "eval \"$(" * 6000,
    "v='" + "w " * 10000 + "'; eval \"$v\"; echo \"" + "$v" * 14000 + "\" | sh",
    "cat <<E |cat " * 3000 + "\n" + "E\n" * 3000 + "sh",
    "cat " + "<<E " * 4000 + "| " + "a;" * 8000 + "\n" + "E\n" * 4000 + "eval $x",
    "echo a | (" * 4000 + "sh" + ")" * 4000, "echo a > f; sh $x; " * 2000, "eval 'eval \"$x\"'; " * 2500,
    "".join(f"echo a > f{n}; sh *{n}; " for n in range(1500)), "for f in " + "a " * 9000 + "; do echo x > $f; sh $f; done",
    "v='" + "a/b " * 3000 + "'; " + "bash -c $v; " * 2000,
    "v='" + "a/b " * 1000 + "'; " + "".join(f"sh -c \"$v {n}\"; " for n in range(50)),
    "v='" + "a/b " * 5000 + "'; " + "cat $v; " * 3000, "v='" + "a.b " * 5000 + "'; " + "curl $v | sh; " * 2000,
    "v='" + "a/b " * 200 + "'; " + "".join(f'cd d{n}; bash -c "$v"; ' for n in range(200)),
    "for x in " + "'a b' " * 16 + "; do for y in " + "'c d' " * 16 + "; do " + "rm $x $y; " * 120 + "done; done",
    "find . " + "-exec rm " * 5000, "v='" + "-exec rm " * 2500 + "'; " + "find $v; " * 2000,
    "".join(f'V{n}="$V{n + 1}"; ' for n in range(2500)) + "eval \"$V0\"", "f() { f \"$@\"; }; " * 2000 + "f 'a b'; eval \"$x\"",
])
def test_a_long_line_is_read_in_time(line):
    within(4, lambda: assess_shell(line, "", cwd="/work/project"))


@pytest.mark.parametrize("line", [
    'echo "{x}; ${{a}}m -rf ~" | sort | sh', 'f() {{ echo "{x}; ${{a}}m -rf ~"; }}; f | sort | sh',
])
def test_a_text_whose_variables_are_too_long_to_fill_in_is_asked_about(line):
    """Its other variables stay as they are written then, so the command that they spell is not seen."""
    hit = assess_shell(f"x='{'a' * 9000}'; a=r; " + line.format(x="$x" * 12), "", cwd="/work/project")
    assert hit is not None and hit.decision == "ask" and hit.limit


@pytest.mark.parametrize("line", [
    "r() { \"$@\"; }; r echo 'rm -rf ~' | sh", "r() { \"$@\"; }; r echo 'rm -rf ~' | sort | sh",
    "r() { echo \"+ $*\"; \"$@\" | sort | sh; }; r echo 'rm -rf ~'", "r() { x=$(\"$@\"); eval \"$x\"; }; r echo 'rm -rf ~'",
    "a() { b \"$@\"; }; b() { eval \"$@\"; }; a 'rm -rf ~'",
])
def test_a_function_that_runs_its_arguments_is_followed_without_the_line_written_out(monkeypatch, line):
    """``dangerous.calls`` finds these too. Where it cannot read a line, this reading is the only one."""
    monkeypatch.setattr(calls, "filled_in", lambda command: ("", False))
    hit = assess_shell(line, "", cwd="/work/project")
    assert hit is not None and hit.decision == "deny"


def test_a_function_whose_end_is_not_clear_counts_in_full():
    assert verdict("f() { case $1 in a) echo '{';; esac; echo 'rm -rf ~'; }; f a | sh") == "deny"
    assert verdict("f() { case $1 in a) echo \"{\";; esac; echo 'rm -rf ~'; }; f a; $CMD") == "deny"   # in doubt it counts


def test_a_variable_with_more_values_than_are_tried_may_name_any_file():
    def line(values: int) -> str:
        return "echo 'rm -rf ~' > z; for f in " + " ".join(f"a{n}" for n in range(values)) + "; do sh $f; done"

    assert verdict(line(shown.MAX_VALUES)) == "allow"
    assert verdict(line(shown.MAX_VALUES + 1)) == "deny"
