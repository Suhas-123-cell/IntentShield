"""What a function, a shell's code or an array hands to a command is read in the command (``dangerous.calls``), and so is a
variable made of other variables. Every command is a string; nothing is run. ``scripts/shell_differential.py`` compares a few
hundred more of these forms with a real bash."""
from __future__ import annotations

import pytest
from timelimits import within

from intentshield.dangerous import assess_shell, calls
from intentshield.dangerous.calls import filled_in


def verdict(command: str) -> str:
    hit = assess_shell(command, cwd="/work/project", infra_rules=True)
    return hit.decision if hit else "allow"


BODIES = [   # a body, and arguments with which it removes the home or a project's folder
    ('rm -rf "$1"', "{}"), ("rm -rf ${1}", "{}"), ('rm "$@"', "-rf {}"), ('rm -rf "$2"', "x {}"), ('rm -rf "${@:2}"', "x {}"),
    ('shift; rm -rf "$1"', "x {}"), ('for d in "$@"; do rm -rf "$d"; done', "x {}"), ('for d; do rm -rf "$d"; done', "x {}"),
    ('while [ $# -gt 0 ]; do rm -rf "$1"; shift; done', "x {}"), ('local d="$1"; rm -rf "$d"', "{}"),
    ('local a=("$@"); rm -rf "${a[@]}"', "{}"), ('case "$1" in x) ;; *) rm -rf "$1" ;; esac', "{}"),
    ("# don't\nrm -rf \"${1:?which}\"", "{}"), ('cat <<E\nit\'s $1\nE\nrm -rf "$1"', "{}"),
]
CALLS = [
    "f() { %s\n}; f %s", "function f { %s\n}\nf %s", "f() ( %s\n); f %s", 'f() { g "$@"; }; g() { %s\n}; f %s',
    "g() { f %s; }; f() { %s\n}; g", 'run() { "$@"; }; f() { %s\n}; run f %s', "f() { %s\n}; if true; then f %s; fi",
    "f() { %s\n}; x=$(f %s)", "f() { %s\n}; x=`f %s`", "f() { %s\n}; Y=1 f %s | cat", "f() { %s\n}; f a b; f %s",
]


@pytest.mark.parametrize("body, given", BODIES)
@pytest.mark.parametrize("call", CALLS)
def test_a_function_is_read_with_the_arguments_of_its_call(call, body, given):
    def line(path: str) -> str:
        words = (given.format(path), body) if call.index("%s\n") > call.index("%s") else (body, given.format(path))
        return call % words

    assert verdict(line("~")) == verdict(line("/etc")) == "deny"
    # a delete of what a variable of the function holds was asked about before calls were followed, and still is
    assert verdict(line("build")) == ("ask" if body.endswith(('"$d"', "done")) and "$1" not in body.rpartition("rm")[2]
                                      and not body.startswith("for d in") else "allow")


@pytest.mark.parametrize("command", [
    'set -- ~; rm -rf "$1"', 'set -- -rf ~; rm "$@"', 'set -- a ~; while [ "$1" ]; do rm -rf "$1"; shift; done',
    "bash -c 'rm -rf \"$1\"' _ ~", "sh -c 'rm -rf \"$0\"' ~", "bash -ec 'rm \"$@\"' _ -rf ~",
    "bash -c 'f() { rm \"$@\"; }; f -rf ~'", "bash -c 'set -- -rf \"$1\"; rm \"$@\"' _ ~",
    "find . -maxdepth 0 -exec sh -c 'rm -rf \"$1\"' _ ~ \\;",
    'a=(--force); git push "${a[@]}" origin main', 'a=(rm -rf); "${a[@]}" ~', 'a=(-rf); a+=(~); rm "${a[@]}"',
    'a=(x ~); rm -rf "${a[1]}"', 'a=(x ~); rm -rf "${a[@]:1}"', "a=(~); rm -rf $a", 'declare -a a=(~); rm -rf "${a[@]}"',
    'a=(\n  -rf   # all of it\n  ~\n)\nrm "${a[@]}"', 'f() { rm -rf "${a[@]}"; }; a=(~); f',
    "x='rm -rf'; y=$x; $y ~", 'd=~; e=$d; rm -rf "$e"', 'b=/; t="${b}etc"; rm -rf "$t"', "a=rm; b=\"$a -rf\"; c=$b; $c ~",
    'l="x $HOME"; for d in $l; do rm -rf "$d"; done', "o=-r; o+=f; p=$o; rm $p ~", 'f() { cat "$1"; }; f ~/.ssh/id_rsa',
])
def test_what_is_handed_on_is_read_where_it_is_used(command):
    assert verdict(command) == "deny"


@pytest.mark.parametrize("command", [
    'log() { echo "[$(date)] $1"; }; log "rm -rf ~ is not run"', "f() { awk '{print $1}' \"$1\"; }; f names.txt",
    'clean() { rm -rf "$1"; }; clean "$(mktemp -d)"', 'files=(a.py b.py); ruff check "${files[@]}"',
    'args=(--release); [ -n "$CI" ] && args+=(--locked); cargo build "${args[@]}"', "bash -c 'echo \"$1\"' _ ~",
    'retry() { for i in 1 2 3; do "$@" && return; sleep 1; done; }; retry npm ci', 'walk() { walk "$1/x"; }; walk ~',
    'base=build; out="$base/web"; ls "$out"', 'set -- a b; echo "$1"', "f() { echo \"$1\"; }; f ~; f /",
    'usage() { cat <<E\nusage: $0 [-f] don\'t\nE\n}; [ $# -gt 0 ] || usage',
])
def test_ordinary_functions_arrays_and_copies_stay_allowed(command):
    assert verdict(command) == "allow"


def test_a_path_that_is_not_known_is_still_asked_about():
    """The value of ``$e`` comes from a command; that ``$d`` can be followed must not make the ask go away."""
    assert verdict('d=$(cat dir); e=$d; rm -rf "$e"') == "ask"
    assert verdict('d=$(cat x); rm -rf "$d"') == "ask"
    assert verdict('d=build; e=$d; rm -rf "$e"') == "allow"   # the line spells the path


@pytest.mark.parametrize("command", ["{v} p=$v; $p ~", "{v} p=$v; q=$p; $q ~", "{v} for d in $v; do e=$d; $e -rf ~; done"])
def test_a_copy_that_is_too_long_to_follow_is_asked_about(command):
    assert verdict(command.format(v="v='rm -rf " + "a " * 5_100 + "';")) == "ask"


@pytest.mark.parametrize("command", [
    'x=~/; rm -rf "${x%/}"', "x=/etc//; rm -rf ${x%%/}", 'clean() { rm -rf "${1%/}"; }; clean ~/', "x=/etc; rm -rf ${x,,}",
    "x=/; y=${x:-a}; rm -rf $y", "for d in x /; do rm -rf ${d-x}; done", "bash -c 'x=~/; rm -rf ${x%/}'",
    'a[0]=~; rm -rf "${a[0]}"', 'a=(x); a[2]=/; rm -rf "${a[@]}"', 'a=([0]=x [1]=~); rm -rf "${a[1]}"',
    'a=(~/); rm -rf "${a[@]%/}"', 'a=(rm x ~); a[1]=-rf; "${a[@]}"',
])
def test_another_spelling_of_the_same_value_is_followed(command):
    assert verdict(command) == "deny"


@pytest.mark.parametrize("command", [
    'd=build/; rm -rf "${d%/}"', 'OUT="${OUT:-build}"; rm -rf "$OUT"', "rm -rf ${x:-build}; x=/", 'a[2]=b; echo "${a[2]}"',
    "f=notes.txt; rm ${f%.txt}.md", "x=${x%/}; ls $x",
    # a value that the line does not show: "$d" is asked about, these spellings were not and are not
    'tmp=$(mktemp -d); trap \'rm -rf "${tmp:-}"\' EXIT', 'd="$PWD/out"; rm -rf "${d%/}"', 'B="$ROOT/build"; rm -rf "${B%/}"',
    'for d in "$OUT"/*/; do rm -rf "${d%/}"; done', 'a[0]=$(mktemp -d); rm -rf "${a[0]}"',
])
def test_another_spelling_of_an_ordinary_value_stays_allowed(command):
    assert verdict(command) == "allow"


def test_an_element_set_in_a_part_that_does_not_run_takes_nothing_away():
    assert verdict('a=(-rf ~); false && a[0]=b; rm "${a[@]}"') == "deny"


def test_a_variable_named_plainly_elsewhere_is_still_asked_about():
    assert verdict('rm -rf "$d" "${d%/}"') == "ask"
    assert verdict('f() { rm -rf "$1"; }; f "${d}"; ls "${d%/}"') == "ask"


WORDS = "w " * 100


@pytest.mark.parametrize("padding", [
    f"a='{WORDS}'; b=$a; : " + "$b " * 250, "a='" + "x" * 9_000 + "'; b=$a; : " + "$b " * 300,
    "f() { " + "shift; " * 200 + "echo $1; }; " + "f a; " * 150, f"a=({WORDS * 20}); " + 'echo "${a[@]}"; ' * 100,
    "".join(f"f{k}() {{ f{k + 1} $1; f{k + 1} $1; }}; " for k in range(14)) + "f0 x",
    "d=" + "".join(f"/a{k}" for k in range(40)) + "; e=$d; ls " + " ".join(f"$e/{k}" for k in range(900)),
], ids=["words", "characters", "shifts", "arrays", "calls", "paths"])
@pytest.mark.parametrize("command", [
    "x='rm -rf'; $x ~", "x='-rf /'; rm $x", 'for d in / b; do rm -rf "$d"; done', "d=/etc; rm -rf $d", "echo 'rm -rf ~' | sh",
    "x='--force origin main'; git push $x", "bash -c 'rm -rf ~'",
])
def test_a_second_reading_takes_nothing_from_the_first(padding, command):
    """The lines before the command use up what the second readings may use. The command is refused as it is without them."""
    assert verdict(f"{padding}; {command}") == "deny"


@pytest.mark.parametrize("calls_of_it", [20, 60, 250, 390])
@pytest.mark.parametrize("helper, call", [
    ('check() {\n  local name="$1" port="$2"\n  if ! curl -fsS "http://localhost:$port/health" > /dev/null; then\n'
     '    echo "$name is not healthy, see /var/log/app/$name.log" >&2\n    return 1\n  fi\n  echo "$name is healthy"\n}',
     "check s 80"),
    ('log() { echo "[$(date)] $1"; }', "log 'the next step'"),
])
def test_a_helper_that_is_called_many_times_is_allowed(helper, call, calls_of_it):
    line = helper + "\n" + "\n".join(f"{call}{k}" for k in range(calls_of_it))
    assert verdict(line) == "allow"
    assert verdict(line + '\nclean() { rm -rf "$1"; }\nclean ~') == "deny"


@pytest.mark.parametrize("limit_name", ["_MAX_WORK", "_MAX_WRITTEN"])
def test_a_call_whose_allowance_is_used_up_is_asked_about(monkeypatch, limit_name):
    line = 'f() { echo "$1"; }; f a; ' + "$(f b); " * 5
    assert verdict(line) == "allow"
    monkeypatch.setattr(calls, limit_name, 60)
    assert verdict(line) == "ask"


def test_the_line_is_written_out():
    line, too_long = filled_in('f() { rm -rf "$1"; }; f ~')
    assert line.split() == ":; { rm -rf ~; }".split() and not too_long
    assert filled_in("git status && ls -la") == ("", False)
    assert filled_in('f() { echo "$1"') == ("", False)


@pytest.mark.parametrize("calls_between", [5, 260, 390])
@pytest.mark.parametrize("before, after", [
    ('go() { cd "$1"; }; go /', "wipe etc"), ('mk() { d="$1"; }; mk /', 'wipe "$d/etc"'),
    ('mk() { a=("$@"); }; mk --force; p() { git push "${a[@]}" origin "$1"; }', "p main"),
    ('save() { echo "$1" > a.sh; }; save "rm -rf ~"', "go() { sh $1; }; go a.sh"),
])
def test_what_one_call_leaves_behind_reaches_a_call_far_after_it(before, after, calls_between):
    """The line is read as one, however long it becomes."""
    helpers = 'log() { echo "$1 $2"; }; wipe() { rm -rf "$1"; }\n'
    assert verdict(helpers + before + "\n" + "log a b\n" * calls_between + after) == "deny"


def test_a_line_with_more_commands_than_are_read_when_it_is_written_out_is_asked_about():
    line = 'f() { echo "$1"; ' + "true; " * 30 + "}; " + "f a; "
    assert verdict(line + "f a; " * 90) == "allow"
    hit = assess_shell(line + "f a; " * 130, cwd="/work/project")
    assert hit and hit.decision == "ask" and "3200 commands when its functions and arrays are written out" in hit.reason


@pytest.mark.parametrize("command", [
    "".join(f"f{i}() {{ f{i + 1} \"$1\"; f{i + 1} \"$1\"; }};" for i in range(30)) + 'f30() { rm -rf "$1"; }; f0 ~',
    "".join(f'f{i}() {{ f{(i + 1) % 900} "$1"; }};' for i in range(900)) + "f0 a;" * 1800,
    'f() { echo "$1"; };' + "f a;" * 11_000, "a=(" + "word " * 4000 + ");" + 'echo "${a[@]}";' * 1500,
    "f() { " + "shift; " * 4000 + "echo $1; " * 3000 + "}; " + "f a; " * 40,
    ": $(: $(: $(f() { " + "shift; " * 4000 + "echo $1; " * 3000 + "}; " + "f a; " * 40 + ")))",
    'f() { rm "$1"; };' + "$(f " * 4000 + ")" * 4000, "a='" + "x " * 9000 + "';" + "for i in $a; do $i; done;" * 800,
], ids=["each calls the next twice", "a circle", "many calls", "a long array", "shifts", "shifts inside", "deep",
        "loops over a long value"])
def test_a_line_made_to_be_slow_is_asked_about_in_time(command):
    assert within(4.0, verdict, command) == "ask"
