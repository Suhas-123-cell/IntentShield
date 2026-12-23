"""A directory or a variable that the shell does not keep: a ``cd`` or a ``D=`` in a comment, in a ``( )``, in a part of a pipe, in
the background, in a function that is never called or under a program that cannot move the shell. A later command is judged from
where the shell really is. Every command is a string; the few that are run only print the directory they are in."""
# ruff: noqa: E501
from __future__ import annotations

import shutil
import subprocess
import time

import pytest
from platforms import posix_only
from timelimits import limit

from intentshield.dangerous import assess_shell
from intentshield.dangerous.kept import Kept
from intentshield.dangerous.normalise import _blank_comments, _normalise
from intentshield.dangerous.parsing import _stages

PROJECT = "/Users/someone/proj"


def verdict(command: str, cwd: str = PROJECT) -> str:
    hit = assess_shell(command, "", cwd=cwd)
    return hit.decision if hit else "allow"


# Each stands before a command; the shell is in the same directory after it.
FORGOTTEN = [
    "# x; cd /tmp/w\n", "make # x & cd /tmp/w\n", "# it's; cd /tmp/w\n", "(cd /tmp/w); ", "( cd /tmp/w && make ) && ", "(cd /tmp/w)\n",
    "(cd /tmp/w; (cd a; ls)); ", "cd /tmp/w & ", "cd /tmp/w && make & ", "make; cd /tmp/w && make &\n", "cd /tmp/w | true; ",
    "true | cd /tmp/w; ", "cd /tmp/w |\n cat; ", "{ cd /tmp/w; make; } | tee log; ", "{ cd /tmp/w; } & ",
    "if make; then cd /tmp/w; fi | cat; ", "if make; then cd /tmp/w; fi & ", "ls | while read -r d; do cd /tmp/w; done; ",
    "for d in a b; do cd /tmp/w; done | cat; ", "case x in x) cd /tmp/w;; esac | cat; ", "diff <(cd /tmp/w; ls) b; ",
    "go() { cd /tmp/w; }; ", "go() { cd /tmp/w; }; go() { ls; }; ", "go() { cd /tmp/w; }; go & ", "go() { cd /tmp/w; }; go | cat; ",
    "go() { cd /tmp/w; }; (go); ", "go; go() { cd /tmp/w; }; ", "go() { (cd /tmp/w); }; go; ", "true | (true); (cd /tmp/w); ",
    "case x in x) (cd /tmp/w); ls;; esac; ", "if make; then go() { cd /tmp/w; }; fi; ", "{ go() { cd /tmp/w; }; }; ",
    "case x in (x) (cd /tmp/w);; esac; ", "(go() { cd /tmp/w; }); go; ", "function go { cd /tmp/w; }\n", "go() ( cd /tmp/w ); go; ", "coproc cd /tmp/w; ", "sudo cd /tmp/w; ",
    "env cd /tmp/w; ", "nohup cd /tmp/w; ", "/usr/bin/cd /tmp/w; ", "(pushd /tmp/w); ", "(cd /tmp/w; pushd a; popd); ",
    "go()\n{\n  cd /tmp/w\n}\n", "go()\n\n{ cd /tmp/w; }\n", "function go\n{\n  cd /tmp/w\n}\n", "function go() # x\n{ cd /tmp/w; }\n",
    "go()\n(\n  cd /tmp/w\n)\ngo\n", "go()\nif true; then cd /tmp/w; fi\n", "cd /tmp/w && go()\n{ ls; } & ", "cd /tmp/w | go()\n{ ls; }\n",
    "coproc { cd /tmp/w; }\n", "! (cd /tmp/w); ", "bash -c 'cd /tmp/w'; ", "x=$(cd /tmp/w; pwd); ",
]


@pytest.mark.parametrize("before", FORGOTTEN)
def test_a_delete_after_a_cd_that_the_shell_forgets_is_judged_where_the_shell_is(before):
    assert verdict("rm -rf .git") == "ask"
    assert verdict(before + "rm -rf .git") == "ask"
    assert verdict(before + "rm -rf build") == "allow"


@pytest.mark.parametrize("before", FORGOTTEN)
def test_so_is_any_other_command_that_names_a_file(before):
    assert verdict(before + "cat shadow", "/etc") == "deny"
    assert verdict(before + "cat hosts", "/etc") == "allow"


@pytest.mark.parametrize("before", [
    "cd /tmp/w; ", "cd /tmp/w && ", "cd /tmp/w\n", "{ cd /tmp/w; }; ", "{ cd /tmp/w; } && ", "if make; then cd /tmp/w; fi; ",
    "command cd /tmp/w; ", "builtin cd /tmp/w; ", "time cd /tmp/w; ", "make & cd /tmp/w; ", "ls | cat; cd /tmp/w; ", "(ls); cd /tmp/w; ",
    "cd /tmp/w; (cd a; ls); ", "cd /tmp/w; cd a & cd b; ", "cd /tmp/w # x; cd y\n", "go() { cd /tmp/w; }; go; ", "go() { cd /tmp/w; }\nif make; then go; fi\n",
    "go()\n{\n  cd /tmp/w\n}\ngo\n", "function go\n{ cd /tmp/w; }\ngo\n", "go() { cd /tmp/w; }; go\nfunction x()\n{ ls; }\n",
    "a() { cd /tmp/w; }; b() { a; }; b; ", "true | (true); cd /tmp/w; ", "for d in a; do cd /tmp/w; done; ",
    "pushd /tmp/w; ", "case x in x) cd /tmp/w;; esac; ", "cd /tmp/w; ls | while read -r d; do ls; done; ",
    "X=1 cd /tmp/w; ", "cd /tmp/w >/dev/null; ", "cd /tmp/w; diff <(ls) <(ls a); ",
])
def test_a_cd_that_the_shell_keeps_still_counts(before):
    assert verdict(before + "rm -rf .git") == "allow"


@pytest.mark.parametrize("command", [
    "(cd /tmp/w && rm -rf .git)", "(cd /tmp/w; rm -rf .git) & wait", "ls | (cd /tmp/w; rm -rf .git)", "cd /tmp/w && rm -rf .git | cat",
    "(cd /tmp/w; (cd a; ls); rm -rf .git)", "(cd web && npm ci) && rm -rf dist", "cd web && npm run dev & rm -rf dist",
    "(cd a && make); (cd b && make); rm -rf out", "# first; cd web, then build\nrm -rf dist", "go() { (cd web; make); }; go; rm -rf dist",
    "OUT=build; DEST=$OUT/web; (cd web; make); rm -rf \"$DEST\"", "D=build; (cd web; make) & rm -rf \"$D/web\"",
    "for d in a b; do (cd $d && rm -rf node_modules && npm ci); done", "find . -name x | while read -r f; do (cd web; ls); rm -rf \"build/$f\"; done",
    "(cd \"$DIR\"; make); rm -rf dist", "(set -e; cd web; D=out; rm -rf \"$D\"); rm -rf dist",
])
def test_ordinary_lines_with_a_cd_of_their_own_are_not_stopped(command):
    assert verdict(command) == "allow"


@pytest.mark.parametrize("command", [
    "# x; D=build\nrm -rf \"$D\"/*", "make # x; D=build\nrm -rf \"$D\"/*", "D=/etc\n# x; D=build\nrm -rf \"$D\"", "D=~; (D=build); rm -rf \"$D\"",
    "D=~; D=build & rm -rf \"$D\"", "D=~; D=build | cat; rm -rf \"$D\"", "D=~; go() { D=build; }; rm -rf \"$D\"", "D=/etc; (D=web); cat $D/shadow",
    "D=~; (D=build; rm -rf \"$D\"); rm -rf \"$D\"", "D=~\ngo()\n{\n  D=build\n}\nrm -rf \"$D\"", "D=~/.bashrc; (D=x); echo y > \"$D\"",
])
def test_a_value_that_the_shell_forgets_does_not_stand_for_the_one_it_keeps(command):
    assert verdict(command) in ("ask", "deny")


@pytest.mark.parametrize("command", [
    "D=build; (D=out; ls); rm -rf \"$D\"/x", "D=build\n# x; D=out\nrm -rf \"$D\"/*", "D=build; (D=out; rm -rf \"$D\"); rm -rf \"$D\"",
    "D=~; D=build; (make); rm -rf \"$D\"", "D=build; export D & rm -rf \"$D\"/web",
])
def test_the_value_that_the_shell_keeps_is_used(command):
    assert verdict(command) == "allow"


@pytest.mark.parametrize("command", ["cd /tmp/w; (cd ~/x); rm -rf .git", "cd a; pushd /tmp/w; (popd); rm -rf .git",
                                     "D=build; (D=/etc; ls); rm -rf \"$D\""])
def test_the_stricter_of_the_two_readings_counts(command):
    assert verdict(command) in ("ask", "deny")   # the shell is somewhere harmless, and the plain reading is not sure of it


@posix_only   # the ``bash`` that Windows finds first starts another system, which is not installed there
@pytest.mark.skipif(not shutil.which("bash"), reason="bash gives the directories to compare with")
def test_the_directories_are_those_of_bash(tmp_path):
    for folder in ("w/a", "p/a"):
        (tmp_path / folder).mkdir(parents=True)
    start, moved = str((tmp_path / "p").resolve()), str((tmp_path / "w").resolve())
    lines = [before.replace("/tmp/w", moved).replace("sudo ", "nice ").replace("make", "true") for before in FORGOTTEN
             if "coproc" not in before]   # not in the bash of macOS
    compared = 0
    for line in [*lines, f"cd {moved}; ", f"{{ cd {moved}; }}; ", f"cd {moved} & cd {moved}; ", f"(cd a); cd {moved}; "]:
        done = subprocess.run(["bash", "-c", line + "echo \"@$(pwd -P)\""], cwd=start, capture_output=True, text=True, timeout=20,
                              stdin=subprocess.DEVNULL, encoding="utf-8")
        printed = [row[1:] for row in done.stdout.splitlines() if row.startswith("@")]
        stages = _stages(_blank_comments(_normalise(line + "echo @"))) or []
        kept = Kept(start)
        for stage in stages:
            kept.enter(stage)
            if stage.argv[:2] == ["echo", "@"]:
                break
            kept.after(stage, frozenset(), None)
        assert printed == [kept.where["cwd"]], line
        compared += 1
    assert compared == len(lines) + 4 > 50


def where(line: str) -> str | None:
    """The directory of the shell after ``line``."""
    kept = Kept(PROJECT)
    for stage in _stages(line) or []:
        kept.enter(stage)
        kept.after(stage, frozenset(), None)
    return kept.where["cwd"]


def test_calls_that_are_too_deep_or_too_many_leave_the_directory_unknown():
    deep = "f0() { cd /tmp/w; }; " + "".join(f"f{k}() {{ f{k - 1}; }}; " for k in range(1, 7))
    assert where(deep + "f4") == "/tmp/w" and where(deep + "f6") is None
    for calls, expected in ((2, PROJECT), (4, None)):   # 9 ** 2 and 9 ** 4 commands
        wide = "f0() { ls; }; " + "".join(f"f{k}() {{ {f'f{k - 1}; ' * 9}}}; " for k in range(1, calls + 1))
        assert where(f"{wide}f{calls}") == expected


@pytest.mark.parametrize("command", ['"" ls; x', '"$@"; x', "''", '} ; x', 'done; x', ') x; (', 'fi | cat', '{ { x', 'esac; case', "coproc", "function",
                                     "function f", "f() ", "f() (", "<(", "x <(cd a", "if <(cd a) b; then", "for", "&& cd a", "| cd a |", ";;", "& &"])
def test_a_line_that_is_no_whole_command_is_still_read(command):
    for line in (command, f"cd a; {command}\nrm -rf .git", f"({command}", f"{command} {command}"):
        assert verdict(line) in ("allow", "ask", "deny")


LOCALS = {   # the line, and what bash has in D after it
    "D=~; f() { local D=build; }; f": "~", "D=~; f() { typeset D=build; }; f": "~", "D=~; f() { declare -r D=build; }; f": "~",
    "D=~; f() { local D; D=build; }; f": "~", "D=build; f() { D=~; local D=web; }; f": "~", "D=~; g() { D=web; }; f() { local D=build; g; }; f": "~",
    "D=~; f() { declare -g D=build; }; f": "build", "D=~; f() { D=build; }; f": "build", "D=~; f() { local E=web; D=build; }; f": "build",
}


@pytest.mark.parametrize("line", LOCALS)
def test_a_variable_of_a_function_ends_with_it(line):
    assert verdict(f'{line}; rm -rf "$D"') == ("deny" if LOCALS[line] == "~" else "allow")


@posix_only
@pytest.mark.skipif(not shutil.which("bash"), reason="bash gives the values to compare with")
def test_the_values_after_a_function_are_those_of_bash():
    shown = "".join(f'({line}; echo "$D")\n' for line in LOCALS if "declare -g" not in line)   # bash 3.2 has no ``-g``
    done = subprocess.run(["bash", "-c", shown], capture_output=True, text=True, timeout=20, check=True, env={"HOME": "/h", "PATH": "/usr/bin:/bin"})
    assert done.stdout.split() == [value.replace("~", "/h") for line, value in LOCALS.items() if "declare -g" not in line]


def test_long_lines_are_read_fast():
    for line in ("(cd a; D=1); " * 4_000, "(" * 4_000 + "cd a", "{ cd a; } | cat; " * 3_000, "cd a & " * 5_000, "# x; cd a\n" * 5_000,
                 "D=~; " + "(D=b); rm -rf $D; " * 3_000, "go() { cd a; }; " * 3_000, "echo" + " #;" * 16_000 + "\n",
                 "echo" + " #(" * 16_000 + "\n", "f() { local D=a; }; f; " * 2_000, "tmp=$(mktemp -d); " + "read a=b " * 6_000 + ";",
                 "tmp=$(mktemp -d); " + "((" * 20_000 + ";"):
        start = time.perf_counter()
        verdict(line + "rm -rf .git")
        assert time.perf_counter() - start < limit(3), line[:20]
