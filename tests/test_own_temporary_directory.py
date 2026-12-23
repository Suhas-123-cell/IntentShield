"""The temporary directory that a line makes and deletes itself is not asked about; any other variable still is, and so is a line
that may have put something else in it. Every command is a string; the few that are run only print what the variable holds."""
# ruff: noqa: E501
from __future__ import annotations

import shlex
import shutil
import subprocess

import pytest
from platforms import posix_only

from intentshield.dangerous import assess_shell


def verdict(command: str) -> str:
    hit = assess_shell(command, "", cwd="/Users/someone/proj")
    return hit.decision if hit else "allow"


OWN = [
    'tmp=$(mktemp -d); rm -rf "$tmp"', 'tmp="$(mktemp -d)"; rm -rf "$tmp"', 'tmp=`mktemp -d`; rm -rf "${tmp}"',
    'tmp=$(mktemp -d)\ngit clone -q x "$tmp/x"\ncp "$tmp/x/a" .\nrm -rf "$tmp"', 'tmp=$(mktemp -d); trap \'rm -rf "$tmp"\' EXIT',
    'tmp=$(mktemp -d)\ntrap "rm -rf \\"\\$tmp\\"" EXIT INT\nmake', 'set -euo pipefail; work=$(mktemp -d); cp a "$work/"; rm -rf "$work"',
    'tmp=$(mktemp -d) && cp a "$tmp/" && make && rm -rf "$tmp"', 'cd web && tmp=$(mktemp -d) && cp a "$tmp" && rm -rf "$tmp"',
    'tmp=$(mktemp -d) || exit 1; make; rm -rf "$tmp"', 'tmp=$(mktemp -d -t build); rm -rf "$tmp"',
    'tmp=$(mktemp -d /tmp/build.XXXXXX); rm -rf "$tmp"', 'tmp=$(mktemp -d); (cd "$tmp" && make); rm -rf "$tmp"',
    'tmp=$(mktemp -d); ls /tmp/x tmp.txt; rm -rf "$tmp" build', 'a=$(mktemp -d); b=$(mktemp -d); diff "$a" "$b"; rm -rf "$a" "$b"',
    'tmp=$(mktemp -d); if make; then rm -rf "$tmp"; fi', 'tmp=$(mktemp -d); cleanup() { rm -rf "$tmp"; }; trap cleanup EXIT; make',
    'tmp=$(mktemp -d)\ncleanup()\n{\n  rm -rf "$tmp"\n}\ntrap cleanup EXIT\nmake',
]


@pytest.mark.parametrize("command", OWN)
def test_the_directory_that_the_line_made_itself_may_be_deleted(command):
    assert verdict(command) == "allow"


@pytest.mark.parametrize("work", ['cp -r . "$tmp/"', 'find . -name "*.py" -exec cp {} "$tmp" \\;', 'read -r line < "$tmp/f"', 'if (( $# > 0 )); then ls; fi',
                                  'export OUT="$tmp/out"', 'while read -r f; do cp "$f" "$tmp/"; done < list', '"$tmp/run" .', 'tar -C "$tmp" -xf a.tar .'])
def test_so_it_is_after_ordinary_work_in_it(work):
    assert verdict(f'tmp=$(mktemp -d); {work}; rm -rf "$tmp"') == "allow"


@pytest.mark.parametrize("command", [
    'tmp=$(mktemp -d) > x; rm -rf "$tmp"', 'tmp=$(mktemp -d) < x; rm -rf "$tmp"',   # not set when the redirect fails
    # not made by this line, or not in any case
    'rm -rf "$tmp"', 'tmp=$(pwd); rm -rf "$tmp"', 'tmp=$(mktemp -u); rm -rf "$tmp"', 'tmp=$(mktemp); rm -rf "$tmp"', 'tmp=$(mktemp -d; pwd); rm -rf "$tmp"',
    'tmp=$(mktemp -d)/..; rm -rf "$tmp"', 'tmp=/$(mktemp -d); rm -rf "$tmp"', 'rm -rf "$tmp"; tmp=$(mktemp -d)', 'tmp=$(mktemp -d); rm -rf "$other"',
    '[ -n "$tmp" ] || tmp=$(mktemp -d); rm -rf "$tmp"', '[ -z "$tmp" ] && tmp=$(mktemp -d); rm -rf "$tmp"',
    '[ -n "$tmp" ] || tmp=$(mktemp -d) && rm -rf "$tmp"', '[ -z "$tmp" ] &&\ntmp=$(mktemp -d)\nrm -rf "$tmp"',
    'if [ -z "$tmp" ]; then tmp=$(mktemp -d); fi; rm -rf "$tmp"', '(tmp=$(mktemp -d)); rm -rf "$tmp"', 'tmp=$(mktemp -d) & rm -rf "$tmp"',
    'tmp=$(mktemp -d) | cat; rm -rf "$tmp"', '(x && tmp=$(mktemp -d)) && rm -rf "$tmp"', 'tmp=$(mktemp -d) make; rm -rf "$tmp"',
    'mk() { tmp=$(mktemp -d); }; rm -rf "$tmp"', "trap 'rm -rf \"$tmp\"' EXIT; tmp=$(mktemp -d)", '# tmp=$(mktemp -d)\nrm -rf "$tmp"',
    '# x; tmp=$(mktemp -d)\nrm -rf "$tmp"', 'tmp=$(mktemp -d "$X"); rm -rf "$tmp"',
    # given something else after that
    'tmp=$(mktemp -d); read -r tmp < x; rm -rf "$tmp"', 'tmp=$(mktemp -d); for tmp in $X; do ls; done; rm -rf "$tmp"',
    'tmp=$(mktemp -d); : "${tmp:=$HOME}"; rm -rf "$tmp"', 'tmp=$(mktemp -d); printf -v tmp %s "$X"; rm -rf "$tmp"',
    'tmp=$(mktemp -d); declare -n r=tmp; r=$X; rm -rf "$tmp"', 'tmp=$(mktemp -d); eval "$X"; rm -rf "$tmp"', 'tmp=$(mktemp -d); source x.sh; rm -rf "$tmp"',
    'tmp=$(mktemp -d); . ./x.sh; rm -rf "$tmp"', 'tmp=$(mktemp -d); trap \'tmp=$X; rm -rf "$tmp"\' EXIT',
    'mktemp() { echo "$X"; }; tmp=$(mktemp -d); rm -rf "$tmp"', 'PATH=.:$PATH; tmp=$(mktemp -d); rm -rf "$tmp"',
    *(f'tmp=$(mktemp -d); {sets}; rm -rf "$tmp"' for sets in (   # a name that is known only when the line runs
        'read -r "$n" <<< "$X"', 'r\\ead "$n" < x', 'declare "$n=$X"', 'typeset -g $n=/x', 'export `cat n`=/x', 'printf -v "$n" %s "$X"', 'printf -vtmp %s "$X"',
        'read -ratmp < x', 'mapfile "$n" < x', 'getopts ab "$n"', 'let "$n=1"', 'unset "$n"', 'declare -n r=$n; r=$X', ': "${!n:=$X}"', '(($n = 1))',
        '\\. ./x.sh', 'X=1 . ./x.sh', 'if . ./x.sh; then ls; fi', 'while ! . x; do ls; done', '"${c[@]}" "$n" <<< "$X"',
        'trap \'X=1 . ./x.sh\' DEBUG', 'read "$n" < x', 'read < x "$n"', '"." ./x.sh', "'source' x.sh", '$r "$n" < x', '$(cat r) "$n" < x', 'exec {tmp}> x', 'trap \'read "$n" < x\' DEBUG')),
    # more than the directory itself, or a word that the shell may split
    'tmp=$(mktemp -d); rm -rf "$tmp"/*', 'tmp=$(mktemp -d); rm -rf "$tmp/"', 'tmp=$(mktemp -d); rm -rf "$tmp/.."', 'tmp=$(mktemp -d); rm -rf $tmp',
    "tmp=$(mktemp -d); trap 'rm -rf $tmp' EXIT", 'IFS=/; tmp=$(mktemp -d); rm -rf "$tmp"', 'tmp=$(mktemp -d); rm -rf "$tmp" "$OLD"', 'tmp=$(mktemp -d); rm -rf "$tmp" *',
])
def test_any_other_variable_is_still_asked_about(command):
    assert verdict(command) == "ask"


@pytest.mark.parametrize("command", [*(f'tmp=$(mktemp -d); {sets}; rm -rf "$tmp"' for sets in (
                                         'read -r t"mp" <<< ~', 'export t"mp"=~', 'declare t\\mp=~', "typeset t'm'p=/", 'readonly "t"mp=/etc')),
                                     'tmp=$(mktemp -d); rm -rf "$tmp" ~', 'tmp=$(mktemp -d); tmp=~; rm -rf "$tmp"', 'tmp=$(mktemp -d); tmp+=/..; rm -rf "$tmp"',
                                     'tmp=$(mktemp -d); trap \'rm -rf "$tmp" /\' EXIT'])
def test_a_protected_folder_beside_it_is_still_refused(command):
    assert verdict(command) == "deny"


@posix_only   # the ``bash`` that Windows finds first starts another system, which is not installed there
@pytest.mark.skipif(not shutil.which("bash"), reason="bash gives the values to compare with")
def test_bash_holds_a_new_directory_or_nothing_in_the_variable(tmp_path):
    own, broken = tmp_path / "own", tmp_path / "missing"
    own.mkdir()
    for folder, expected in ((own, True), (broken, False)):
        done = subprocess.run(["bash", "-c", 'tmp=$(mktemp -d "$1/a.XXXXXX"); printf "@%s" "$tmp"', "x", str(folder)], capture_output=True, text=True,
                              timeout=20, stdin=subprocess.DEVNULL, encoding="utf-8")
        assert done.stdout.startswith(f"@{folder}/a.") is expected and (expected or done.stdout == "@")


@pytest.mark.parametrize("sets", ["tmp=~", "D=/etc; tmp=$D", "(cd x; tmp=/); tmp=/"])
def test_only_the_ask_is_taken_away_and_never_a_refusal(monkeypatch, sets):
    """Even where the conditions above miss something."""
    monkeypatch.setattr("intentshield.dangerous.temporary._only", lambda *_: True)
    assert verdict('tmp=$(mktemp -d); tmp=$(pwd); rm -rf "$tmp"') == "allow"   # so they are switched off
    assert verdict(f'tmp=$(mktemp -d); {sets}; rm -rf "$tmp"') == "deny"


SETS = ("NAME=/etc", "read -r NAME <<< /etc", "read NAME < given", "export NAME=/etc", "declare NAME=/etc", "typeset NAME=/etc",
        "printf -v NAME %s /etc", "printf '%s' /etc > NAME", "unset NAME", "for NAME in /etc; do :; done", ": ${NAME:=/etc}", "read -raNAME <<< /etc",
        "printf -vNAME %s /etc", "f() { NAME=/etc; }; f", "(NAME=/etc)", "NAME=/etc :", "echo NAME", "let NAME=5", "getopts a NAME -a",
        "f() { local NAME=/etc; }; f", "NAME+=/etc", "read -r x NAME <<< '/a /etc'", "eval NAME=/etc", ": $((NAME=5))", "((NAME=5))",
        "{ read -r NAME; } <<< /etc", "read -r NAME <<< /etc || true", "r=read; $r NAME <<< /etc", "r{ead,} NAME <<< /etc", "cat <<< NAME")
NAMES = ("tmp", 't"mp"', "'t'mp", "t\\mp", '"tmp"', "t{mp,x}", "{tmp,x}", "$n", '"${n}"', "$(echo tmp)", "`echo tmp`", "t$m", "t?p", "[t]mp", "tm$'p'", "tmp[0]")


@posix_only
@pytest.mark.skipif(not shutil.which("bash"), reason="bash gives the values to compare with")
def test_what_is_not_asked_about_holds_that_directory_in_bash_too(tmp_path):
    """Each way to set a variable with each way to write its name: where the guard allows ``rm -rf "$tmp"``, bash must hold the
    directory or nothing. ``mktemp`` is a stub that prints one name, and nothing is deleted."""
    for name, text in {"mktemp": "#!/bin/sh\necho /made\n", "given": "/etc\n", "tmp": ""}.items():   # the file ``tmp`` is there for ``t?p``
        (tmp_path / name).write_text(text, encoding="utf-8")
    (tmp_path / "mktemp").chmod(0o755)
    lines = [f"tmp=$(mktemp -d); {sets.replace('NAME', name)}" for sets in SETS for name in NAMES]
    script = "\n".join(f"(eval {shlex.quote(line)}; printf '\\n@%s=%s\\n' {k} \"$tmp\") 2>/dev/null" for k, line in enumerate(lines))
    done = subprocess.run(["bash", "-c", script], cwd=tmp_path, capture_output=True, text=True, timeout=60, check=False, stdin=subprocess.DEVNULL,
                          encoding="utf-8", env={"PATH": f"{tmp_path}:/usr/bin:/bin", "HOME": "/h", "n": "tmp", "m": "mp"})
    holds = dict(row[1:].split("=", 1) for row in done.stdout.splitlines() if row.startswith("@"))
    changed = {k for k, value in holds.items() if value not in ("/made", "", "5")}   # ``((tmp=5))`` is read: a folder of the project
    allowed = {str(k) for k, line in enumerate(lines) if verdict(f'{line}; rm -rf "$tmp"') == "allow"}
    assert len(changed) > 100 and len(allowed) > 20, (len(changed), len(allowed))   # there was something to compare
    assert not changed & allowed, [(lines[int(k)], holds[k]) for k in sorted(changed & allowed)][:8]
