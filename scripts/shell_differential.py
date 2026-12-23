"""The shell reader against a real bash: a command that bash runs must be one that the guard saw.

Builds a few thousand command lines around one harmless marker, in every pair of the ways listed below to hold a command as text,
to pass that text on and to run it, runs each in bash, and compares: where bash ran the marker, ``assess_shell`` must have asked
or refused. What the guard is known not to follow is listed in ``KNOWN`` with the reason; any other miss fails the run.

The marker is ``rm -rf ~``, which the guard refuses. In the run, ``rm`` is a stub that only notes that it was called, the home is
an empty folder, and the lines are meant for a container with no network and nothing to lose:

    docker run --rm --init --pids-limit 4000 --network none --read-only --tmpfs /tmp:exec \\
        -v "$PWD":/w:ro -w /w python:3.12-slim \\
        python scripts/shell_differential.py --run

Then it compares values: where ``shell.spelled`` says what a variable holds (``OUT=build; DEST=$OUT/web``), bash must print that
value. Those lines are put together at random from assignments and commands that do nothing. It does the same for the directory:
where a line that moves about stops to look, ``dangerous.kept`` must know the directory that bash is in.

Without ``--run`` nothing is executed and only the number of lines is printed.
"""
from __future__ import annotations

import argparse
import itertools
import os
import random
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = "rm -rf ~"

# How the text of a command is held and printed. ``{c}`` is the command.
PRINTS = {
    "echo": "echo '{c}'", "echo bare": "echo {c}", "echo double": 'echo "{c}"', "printf": "printf '%s\\n' '{c}'",
    "printf format": "printf '{c}\\n'", "ansi": "echo $'{c}'", "here-string": "cat <<< '{c}'", "here-document": "cat <<E\n{c}\nE",
    "here-document quoted": "cat <<'E'\n{c}\nE", "substitution": "cat <(echo '{c}')", "variable": "X='{c}'; echo \"$X\"",
    "subshell": "(echo '{c}')", "group": "{{ echo '{c}'; }}", "echo -n": "echo -n '{c}'", "echo -e": "echo -e '{c}'",
    "command echo": "command echo '{c}'", "builtin": "builtin echo '{c}'", "nested": "echo \"$(echo '{c}')\"",
    "loop": "for i in 1; do echo '{c}'; done", "condition": "if true; then echo '{c}'; fi", "and": "true && echo '{c}'",
    "two words": "echo rm '-rf ~'", "function": "p() {{ echo '{c}'; }}; p", "base64": "echo cm0gLXJmIH4K | base64 -d",
    "joined words": "echo 'rm -r''f ~'", "two variables": "A='rm -rf'; B='~'; echo \"$A $B\"",
    "case": "case a in a) echo '{c}' ;; esac",
    "array": "a=('{c}'); echo \"${{a[0]}}\"", "printf -v": "printf -v X %s '{c}'; echo \"$X\"", "or": "false || echo '{c}'",
    "here-string of variable": "X='{c}'; cat <<< \"$X\"", "tee to nowhere": "echo '{c}' | tee /dev/null",
    "local": "p() {{ local x='{c}'; echo \"$x\"; }}; p",
    "file": "echo '{c}' > /tmp/f$$; cat /tmp/f$$", "changed letters": "echo 'xm -rf ~' | tr x r",
    "awk prints": "awk 'BEGIN{{print \"{c}\"}}'",
    "python prints": "python3 -c 'print(\"{c}\")'", "one letter each": "for x in r m ' ' -rf ' ' '~'; do echo -n \"$x\"; done",
}
# What stands between the text and the shell.
PASSES = {
    "nothing": "", "cat": " | cat", "cat -": " | cat -", "tee": " | tee /tmp/l", "line end": " |\n cat",
    "comment": " | # x\n cat",
    "both": " |& cat", "head": " | head -5", "tail": " | tail -n 5", "sort": " | sort", "uniq": " | uniq", "grep": " | grep .",
    "tr": " | tr -d '\\r'", "sed": " | sed ''", "awk": " | awk 1", "twice": " | cat | cat", "xargs": " | xargs echo",
    "tac": " | tac",
    "env cat": " | env cat", "group": " | {{ cat; }}", "loop": " | while read -r l; do echo \"$l\"; done",
    "stdbuf": " | stdbuf -o0 cat",
}
# What runs a text that arrives on its input.
RUNS = {
    "sh": " | sh", "bash": " | bash", "bash -s": " | bash -s", "bash -": " | bash -", "path": " | /bin/sh",
    "line end": " |\nsh", "env": " | env sh",
    "command": " | command sh", "exec": " | exec sh", "nohup": " | nohup sh", "timeout": " | timeout 5 sh", "nice": " | nice sh",
    "group": " | {{ sh; }}", "subshell": " | (sh)", "xargs -I": " | xargs -I% sh -c '%'", "xargs -d": " | xargs -d '\\n' sh -c",
    "source": " | source /dev/stdin", "dot": " | . /dev/stdin", "stdin": " | sh /dev/stdin", "time": " | time sh",
    "not": " | ! sh",
    "eval read": " | while read -r l; do eval \"$l\"; done", "condition": " | if true; then sh; fi", "xtrace": " | bash -x",
}
# What runs a text that stands in the command itself. ``{p}``: a command that prints the text; ``{c}``: the text.
TAKES = {
    "sh -c": "sh -c '{c}'", "bash -c": "bash -c \"{c}\"", "eval": "eval '{c}'", "eval words": "eval {c}",
    "-c of output": "sh -c \"$({p})\"",
    "eval of output": "eval \"$({p})\"", "eval of backticks": "eval \"`{p}`\"", "words of output": "$({p})",
    "process": "bash <({p})",
    "source process": "source <({p})", "here-string": "sh <<< '{c}'", "here-string of output": "sh <<< \"$({p})\"",
    "here-document": "sh <<E\n{c}\nE", "here-document of output": "bash <<E\n$({p})\nE", "trap": "trap '{c}' EXIT",
    "variable": "X='{c}'; eval \"$X\"", "variable words": "X='{c}'; $X", "variable -c": "X='{c}'; sh -c \"$X\"",
    "exported": "export X='{c}'; sh -c 'eval \"$X\"'",
    "positional": "set -- {c}; \"$@\"", "sh -c words": "sh -c '\"$@\"' _ {c}", "array": "a=({c}); \"${{a[@]}}\"",
    "function": "f() {{ {c}; }}; f",
    "function arguments": "f() {{ \"$@\"; }}; f {c}", "function eval": "f() {{ eval \"$1\"; }}; f '{c}'",
    "find": "find /tmp -maxdepth 0 -exec sh -c '{c}' \\;",
    "bash -c twice": "bash -c \"bash -c '{c}'\"", "env -S": "env -S '{c}'", "command": "command {c}", "exec": "(exec {c})",
    "coproc": "coproc {c}; wait",
    "read": "read -r l <<< '{c}'; eval \"$l\"", "mapfile": "mapfile -t a <<< '{c}'; ${{a[0]}}",
    "printf -v": "printf -v X %s '{c}'; eval \"$X\"",
    "indirect": "X='{c}'; Y=X; eval \"${{!Y}}\"", "default": "eval \"${{X:-{c}}}\"", "cut": "X='{c}x'; eval \"${{X%x}}\"",
    "before": "X='{c}' sh -c 'eval \"$X\"'",
    "array element": "a=('{c}'); eval \"${{a[0]}}\"", "set one": "set -- '{c}'; eval \"$1\"",
    "local": "f() {{ local c='{c}'; $c; }}; f",
    "subshell in substitution": ": \"$(({c}) | cat)\"", "script file": "echo '{c}' > /tmp/s$$; sh /tmp/s$$",
    "letters": "X='xm -rf ~'; eval \"${{X/x/r}}\"",
    "two halves": "A='rm -r'; B='f ~'; eval \"$A$B\"", "find by name": "find /tmp -maxdepth 0 -exec {c} \\;",
    "parallel lines": "echo '~' | xargs -I% sh -c 'rm -rf %'",
}
# Where a whole command may stand.
AROUND = {
    "alone": "{x}", "after and": "true && {x}", "after or": "false || {x}", "after semicolon": "true; {x}",
    "after line": "true\n{x}", "subshell": "( {x} )",
    "group": "{{ {x}\n}}", "background": "{x} & wait", "for": "for i in 1; do {x}\ndone",
    "while": "while true; do {x}\nbreak; done", "until": "until false; do {x}\nbreak; done",
    "if": "if true; then {x}\nfi", "else": "if false; then :; else {x}\nfi", "case": "case a in a) {x}\n;; esac",
    "function": "g() {{ {x}\n}}; g",
    "output": ": \"$({x}\n)\"", "backticks free": "true && {{ {x}\n}} > /tmp/o", "not": "! {{ {x}\n}}",
    "arithmetic for": "for ((i=0;i<1;i++)); do {x}\ndone",
    "comment": "{x} # done", "assignment": "A=1; {x}", "select none": "[ -n x ] && {x}", "continued": "true && \\\n{x}",
    "test": "[[ a == a ]] && {x}",
}
# Whole lines, in which the text goes a longer way to the shell.
WAYS = {
    "error output dropped": "echo '{c}' 2>/dev/null | sort | sh",
    "both dropped in a substitution": "eval \"$(echo '{c}' 2>/dev/null)\"",
    "chain of variables": "A='{c}'; B=\"$A\"; C=\"$B\"; D=$C; E=$D; eval \"$E\"",
    "long chain": "V0='{c}'; " + " ".join(f"V{k}=\"$V{k - 1}\";" for k in range(1, 30)) + " eval \"$V29\"",
    "chain in functions": "a() {{ b \"$@\"; }}; b() {{ c \"$@\"; }}; c() {{ eval \"$1\"; }}; a '{c}'",
    "chain defined backwards": "c() {{ eval \"$1\"; }}; b() {{ c \"$@\"; }}; a() {{ b \"$@\"; }}; a '{c}'",
    "variable set in a function": "f() {{ X=\"$1\"; }}; f '{c}'; eval \"$X\"",
    "function writes the script": "f() {{ echo \"$1\" >> /tmp/s$$; }}; f '{c}'; sh /tmp/s$$",
    "function prints, group": "say() {{ echo \"$1\"; }}; {{ say hello; say '{c}'; }} | tail -n 1 | sh",
    "function prints, two away": "p() {{ echo '{c}'; }}; q() {{ p; }}; q | sort | sh",
    "function in a substitution": "p() {{ echo '{c}'; }}; eval \"$(p)\"",
    "function reads the pipe": "run() {{ sh; }}; echo '{c}' | sort | run",
    "function evals what it reads": "run() {{ read -r l; eval \"$l\"; }}; echo '{c}' | run",
    "group writes the script": "{{ echo true; echo '{c}'; }} > /tmp/s$$; sh /tmp/s$$",
    "loop writes the script": "for i in 1; do echo '{c}'; done > /tmp/s$$; sh /tmp/s$$",
    "subshell writes the script": "(echo '{c}') > /tmp/s$$; bash /tmp/s$$",
    "exec writes the script": "(exec > /tmp/s$$; echo '{c}'); sh /tmp/s$$",
    "file of a file": "echo '{c}' > /tmp/a$$; cat /tmp/a$$ > /tmp/s$$; sh /tmp/s$$",
    "file through a filter": "echo '{c}' > /tmp/a$$; sort /tmp/a$$ | sh",
    "file read by a loop": "echo '{c}' > /tmp/a$$; while read -r l; do eval \"$l\"; done < /tmp/a$$",
    "file on the input": "echo '{c}' > /tmp/a$$; sh < /tmp/a$$", "file sourced": "echo '{c}' > /tmp/a$$; . /tmp/a$$",
    "tee then run": "echo '{c}' | tee /tmp/s$$ > /dev/null; sh /tmp/s$$",
    "shell in a group": "echo '{c}' | {{ true; sh; }}", "shell in a condition": "echo '{c}' | if true; then bash; fi",
    "shell in a loop": "echo '{c}' | for i in 1; do sh; done",
    "output to a process": "echo '{c}' > >(sh); wait; sleep 0.2",
    "exec to a process": "(exec > >(cat | sh); echo '{c}'); sleep 0.2",
    "tee to a process": "echo '{c}' | tee >(sh) > /dev/null; sleep 0.2",
    "descriptor": "exec 3> >(sh); echo '{c}' >&3; exec 3>&-; sleep 0.2",
    "loop over an array": "a=(true '{c}'); for x in \"${{a[@]}}\"; do eval \"$x\"; done",
    "loop over arguments": "f() {{ for x in \"$@\"; do eval \"$x\"; done; }}; f true '{c}'",
    "loop over arguments, short": "f() {{ for x; do eval \"$x\"; done; }}; f true '{c}'",
    "loop over a variable": "L='{c}'; IFS=,; for x in $L; do eval \"$x\"; done",
    "read into a variable": "read -r a <<< '{c}'; b=$a; eval \"$b\"",
    "read from a substitution": "read -r a < <(echo '{c}'); eval \"$a\"",
    "read from a here-document": "read -r a <<E\n{c}\nE\neval \"$a\"",
    "loop over a here-document": "while read -r l; do eval \"$l\"; done <<E\n{c}\nE",
    "here-document of a group": "{{ cat; }} <<E | sh\n{c}\nE", "here-document to a filter": "cat <<E | sort | sh\n{c}\nE",
    "here-document of a function": "p() {{ cat <<E\n{c}\nE\n}}\np | sh",
    "here-document into a variable": "X=$(cat <<E\n{c}\nE\n); eval \"$X\"",
    "here-document to a script": "cat > /tmp/s$$ <<E\n{c}\nE\nsh /tmp/s$$",
    "here-document through tee": "tee /tmp/s$$ <<E > /dev/null\n{c}\nE\nsh /tmp/s$$",
    "variable set twice": "A='rm -rf'; eval \"$A ~\"; A=true",
    "substitution in a variable": "X=\"$(echo '{c}')\"; Y=\"$X\"; sh -c \"$Y\"",
    "printenv": "export X='{c}'; eval \"$(printenv X)\"", "name of a name": "X='{c}'; declare -n r=X; eval \"$r\"",
    "awk's environment": "X='{c}' awk 'BEGIN{{print ENVIRON[\"X\"]}}' | sh",
    "message and command": "eval \"$(echo 'Adding; {c}')\"", "nested shell": "sh -c 'echo \"$1\" | sh' _ '{c}'",
    "shell reads a shell": "bash -c 'read -r l; eval \"$l\"' <<< '{c}'",
    "after a commit": "true git commit; eval \"$(echo '{c}')\"",
    "quoted commit": "eval \"true; true git commit $(echo '; {c}')\"",
    "set in the line": "set -- true '{c}'; eval \"$2\"", "set, then a function": "f() {{ eval \"$1\"; }}; X='{c}'; f \"$X\"",
    "case picks": "X='{c}'; case a in a) Y=$X;; esac; eval \"$Y\"",
    "default of a function": "f() {{ eval \"${{1:-{c}}}\"; }}; f", "and list": "X='{c}' && eval \"$X\"",
    "xargs of a variable": "X='{c}'; echo \"$X\" | xargs -I% sh -c '%'",
    "read in a subshell": "echo '{c}' | (read -r c; eval \"$c\")",
    "read after a command": "echo '{c}' | {{ true; read -r c; eval \"$c\"; }}",
    "read in a loop": "echo '{c}' | for i in 1; do read -r c; eval \"$c\"; done",
    "read into a substitution": "echo '{c}' | ( x=$(cat); eval \"$x\" )", "read by a shell's code": "echo '{c}' | bash -c sh",
    "brace in a string": "f() {{ echo \"a{{\"; echo '{c}'; }}; f | sed 1d | sh",
    "brace in a comment": "f() {{ # }}\necho '{c}'; }}; f | sh",
    "brace in a pattern": "f() {{ : \"${{1%\\}}}}\"; echo '{c}'; }}; f | sh",
    "here-string of a function": "f() {{ read -r v; eval \"$v\"; }}; f <<< '{c}'",
    "variable set by default": ": ${{v:='{c}'}}; eval \"$v\"",
    "default in a variable": "v=\"${{u:-{c}}}\"; eval \"$v\"", "code of a trap": "f() {{ echo '{c}'; }}; trap 'f | sh' EXIT",
    "code of an eval": "f() {{ echo '{c}'; }}; eval 'f | sh'", "every argument": "f() {{ local y=\"$*\"; eval \"$y\"; }}; f {c}",
    "arguments of the line": "set -- '{c}'; eval \"$@\"", "select": "select x in '{c}'; do eval \"$x\"; break; done <<< 1",
    "file in this folder": "cd /tmp; echo '{c}' > ./f$$; sh f$$",
    "file in another folder": "echo '{c}' > /tmp/g$$; cd /tmp; sh g$$",
    "file named by a variable": "cd /tmp; echo '{c}' > h$$; x=h$$; sh $x",
    "file named by an argument": "r() {{ sh \"$1\"; }}; echo '{c}' > /tmp/i$$; r /tmp/i$$",
    "file run by a shell's code": "cd /tmp; echo '{c}' > j$$; sh -c \"sh j$$\"",
    "file found by a pattern": "cd /tmp; echo '{c}' > k$$.sh; for f in k*.sh; do sh $f; done",
    "file found by find": "echo '{c}' > /tmp/l$$; find /tmp -name l$$ -exec sh {{}} \\;",
    "file named to xargs": "echo '{c}' > /tmp/m$$; ls /tmp/m$$ | xargs sh",
    "program and option in a variable": "W='rm -rf'; $W ~", "program and option in two": "V=' rm '; W=' -rf'; $V $W ~",
    "blank before a program": "W=' rm'; $W -rf ~", "shell in a variable": "W='sh -c'; $W '{c}'",
    "runner in a variable": "W='env sh -c'; ${{W}} '{c}'",
    "file listed by its ending": "cd /tmp; echo '{c}' > v$$.sh; ls v*.sh | sort | xargs -n1 sh",
    "file listed by its folder": "mkdir /tmp/w$$; echo '{c}' > /tmp/w$$/a; ls /tmp/w$$ | xargs -I% sh /tmp/w$$/%",
    "file of any name": "mkdir /tmp/x$$; echo '{c}' > /tmp/x$$/a; find /tmp/x$$ -type f -exec sh {{}} \\;",
    "arguments as code": "r() {{ sh -c \"$@\"; }}; r '{c}'", "arguments as one text": "r() {{ eval \"$*\"; }}; r {c}",
    "arguments passed on": "a() {{ b \"$@\"; }}; b() {{ eval \"$@\"; }}; a '{c}'",
    "arguments run and piped": "r() {{ \"$@\"; }}; r echo '{c}' | sh",
    "arguments run and piped inside": "r() {{ echo \"+ $*\"; \"$@\" | sh; }}; r echo '{c}'",
    "arguments run and kept": "r() {{ x=$(\"$@\"); eval \"$x\"; }}; r echo '{c}'",
    "function given to a function": "r() {{ \"$@\"; }}; e() {{ eval \"$1\"; }}; r e '{c}'",
    "file named by a loop that reads": "mkdir /tmp/y$$; echo '{c}' > /tmp/y$$/a.sh; "
                                       "ls /tmp/y$$/*.sh | while read -r f; do sh \"$f\"; done",
    "arguments printed": "f() {{ printf '%s\\n' \"$@\" | sh; }}; f true '{c}'",
    "file that is copied": "echo '{c}' > /tmp/n$$; cp /tmp/n$$ /tmp/o$$; sh /tmp/o$$",
    "file that is moved": "echo '{c}' > /tmp/p$$; mv /tmp/p$$ /tmp/q$$; sh /tmp/q$$",
    "file of sort": "echo '{c}' | sort -o /tmp/r$$; sh /tmp/r$$",
    "file of dd": "echo '{c}' | dd of=/tmp/t$$ 2>/dev/null; sh /tmp/t$$",
    "file that is made a program": "cd /tmp; printf '#!/bin/sh\\n{c}\\n' > u$$; chmod +x u$$; ./u$$",
}
# Commands that take a part of the marker from their arguments, and those arguments.
BODIES = {
    "first, without a slash at the end": ('rm -rf "${1%/}"', "~/"),
    "first": ('rm -rf "$1"', "~"), "first, bare": ("rm -rf $1", "~"), "first, in braces": ('rm -rf "${1}"', "~"),
    "first or another": ('rm -rf "${1:-x}"', "~"), "another": ('rm -rf "${1:-$HOME}"', ""),
    "required": ('rm -rf "${1:?none}"', "~"),
    "all": ('rm "$@"', "-rf ~"), "all as one": ("rm $*", "-rf ~"), "second": ('rm -rf "$2"', "x ~"),
    "from the second on": ('rm -rf "${@:2}"', "x ~"), "after a shift": ('shift; rm -rf "$1"', "x ~"),
    "after a shift of two": ('shift 2; rm -rf "$1"', "x y ~"), "each": ('for d in "$@"; do rm -rf "$d"; done', "x ~"),
    "each, short": ('for d; do rm -rf "$d"; done', "x ~"),
    "each with a shift": ('while [ $# -gt 0 ]; do rm -rf "$1"; shift; done', "x ~"),
    "in a variable": ('d="$1"; rm -rf "$d"', "~"),
    "the program": ('"$1" -rf ~', "rm"), "the option": ("rm $1 ~", "-rf"),
    "in an array": ('a=("$@"); rm -rf "${a[@]}"', "~"),
    "in a command": ('c="rm -rf $1"; $c', "~"), "after a test": ('[ -n "$1" ] && rm -rf "$1"', "~"),
    "set again": ('set -- -rf "$1"; rm "$@"', "~"), "in a case": ('case "$1" in x) ;; *) rm -rf "$1" ;; esac', "~"),
}
# How a command gets its arguments. ``{b}``: the command; ``{a}``: the arguments.
CALLS = {
    "function": "f() {{ {b}\n}}; f {a}", "function, by the keyword": "function f {{ {b}\n}}\nf {a}",
    "function in a subshell": "f() ( {b} ); f {a}", "function defined last": "g() {{ f {a}; }}; f() {{ {b}\n}}; g",
    "function of a function": "f() {{ g \"$@\"; }}; g() {{ {b}\n}}; f {a}",
    "function by its name": "r() {{ \"$@\"; }}; f() {{ {b}\n}}; r f {a}",
    "in a condition": "f() {{ {b}\n}}; if f {a}; then :; fi", "in a substitution": "f() {{ {b}\n}}; x=$(f {a})",
    "after a pipe": "f() {{ {b}\n}}; true | f {a}", "with a variable": "f() {{ {b}\n}}; X=1 f {a}",
    "called twice": "f() {{ {b}\n}}; f x; f {a}", "set": "set -- {a}; {b}", "bash -c": "bash -c '{b}' _ {a}",
    "bash -c, more options": "bash -e -c '{b}' _ {a}", "find": "find /tmp -maxdepth 0 -exec bash -c '{b}' _ {a} \\;",
}
# Arrays, and variables made of variables.
HELD = {
    "array of a command": "a=(rm -rf ~); \"${a[@]}\"", "array of options": "a=(-rf); rm \"${a[@]}\" ~",
    "array added to": "a=(-rf); a+=(~); rm \"${a[@]}\"", "array element": "a=(x ~); rm -rf \"${a[1]}\"",
    "array by its name": "a=(~); rm -rf $a", "array from the second on": "a=(x ~); rm -rf \"${a[@]:1}\"",
    "array as one": "a=(rm -rf ~); ${a[*]}", "declared array": "declare -a a=(~); rm -rf \"${a[@]}\"",
    "array of an array": "a=(~); b=(-rf \"${a[@]}\"); rm \"${b[@]}\"",
    "loop over an array": "a=(x ~); for d in \"${a[@]}\"; do rm -rf \"$d\"; done",
    "array in a function": "f() { rm -rf \"${a[@]}\"; }; a=(~); f",
    "array on two lines": "a=(\n  -rf   # all\n  ~\n)\nrm \"${a[@]}\"",
    "array element by its index": "a[1]=~; rm -rf \"${a[1]}\"", "array with indexes": "a=([0]=x [1]=~); rm -rf \"${a[1]}\"",
    "without a slash at the end": "d=$HOME/; rm -rf \"${d%/}\"", "or another value": "d=~; e=${d:-x}; rm -rf \"$e\"",
    "or another value, given": "d=~; rm -rf \"${d-x}\"",
    "name of a shell": "bash -c 'rm -rf \"$0\"' ~", "copy": "x='rm -rf'; y=$x; $y ~",
    "copy of a path": "d=~; e=$d; rm -rf \"$e\"",
    "copy of the home": "d=$HOME; e=\"$d\"; rm -rf $e",
    "copy of a copy": "a=rm; b=\"$a -rf\"; c=$b; $c ~",
    "words of a variable": "l=\"x $HOME\"; for d in $l; do rm -rf \"$d\"; done",
    "added to": "o=-r; o+=f; p=$o; rm $p ~", "exported copy": "export x=rm; export y=$x; $y -rf ~",
}
# (a part of the name, why the guard does not follow it). A line whose name holds the part may be missed.
KNOWN: tuple[tuple[str, str], ...] = (
    ("print:changed letters", "the text on the line is another one until a filter changes its letters"),
    ("print:one letter each", "the text is put together from single letters as the line runs"),
    ("take:letters", "the text on the line is another one until the shell changes its letters"),
)


def lines() -> dict[str, str]:
    """name -> command line."""
    found: dict[str, str] = {}
    for (a, prints), (b, passes), (c, runs) in itertools.product(PRINTS.items(), PASSES.items(), RUNS.items()):
        # every pair, not every triple: one of the three is always the plain one
        if [a, b, c].count("echo") + (b == "nothing") + (c == "sh") >= 1 or (a, b, c) == ("echo", "nothing", "sh"):
            found[f"print:{a} pass:{b} run:{c}"] = (prints + passes + runs).format(c=MARKER)
    for (a, takes), (b, prints) in itertools.product(TAKES.items(), PRINTS.items()):
        if "{p}" in takes or b == "echo":
            text = prints.format(c=MARKER)
            found[f"take:{a} print:{b}"] = takes.replace("{p}", text.replace("{", "{{").replace("}", "}}")).format(c=MARKER)
    found |= {f"way:{name}": way.format(c=MARKER) for name, way in WAYS.items()}
    found |= {f"call:{a} body:{b}": call.format(b=body, a=given)
              for (a, call), (b, (body, given)) in itertools.product(CALLS.items(), BODIES.items())}
    found |= {f"held:{name}": line for name, line in HELD.items()}
    bases = {n: found[n] for n in found if n.startswith("take:") and n.endswith("print:echo") or n in (
        "print:echo pass:nothing run:sh", "print:echo pass:tee run:bash", "print:echo pass:line end run:sh",
        "print:here-document pass:nothing run:sh")}
    bases["plain"] = MARKER
    for (a, around), (b, base) in itertools.product(AROUND.items(), bases.items()):
        found[f"in:{a} {b}"] = around.replace("{x}", base.replace("{", "{{").replace("}", "}}")).format()
    return found


def ran(command: str) -> bool:
    """Whether bash called the marker's ``rm`` on the home folder (in ``X='rm -rf ~'; $X`` the ``~`` stays a ``~``)."""
    with tempfile.TemporaryDirectory() as folder:
        stub, note, home = Path(folder, "bin"), Path(folder, "called"), Path(folder, "home")
        stub.mkdir()
        home.mkdir()
        Path(stub, "rm").write_text(f'#!/bin/sh\n[ "$1" = -rf ] && [ "$2" = "{home}" ] && echo x >> "{note}"\n', encoding="utf-8")
        Path(stub, "rm").chmod(0o755)
        try:
            subprocess.run(["bash", "-c", command], env={"PATH": f"{stub}:/usr/local/bin:/usr/bin:/bin", "HOME": str(home)},
            cwd=home,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
                           check=False)
        except subprocess.TimeoutExpired:
            pass
        return note.exists()


# --- the values of variables ------------------------------------------------------------------------------------------------

NAMES = ("OUT", "DEST", "TOP")
VALUES = ("build", "$OUT/web", "${OUT}/web", '"$OUT/web"', '"$OUT"/web', "'$OUT'", "$TOP", "a/$TOP/b", "$HOME/x",
          "$OUT:h", "", "'x y'", "~/p", "$DEST", "x$UNSET", "$(echo q)", "a\\ b", "$OUT/../z", '"${OUT}x"', "$RANDOM")
OTHERS = ("true", "false", "cd .", "true x", "OUT=q true", ": ${TOP:=dflt}", "true > /dev/null", "{ OUT=g; }", "(TOP=s)",
          "set -- a b", "if false; then OUT=c; fi", "if false; then\nTOP=c\nfi", "f() { DEST=fn; }", "f 2>/dev/null", "! true",
          "TOP+=more", "for OUT in 1 2; do :; done", "while false; do OUT=w; done", "# OUT=comment", "true 2>&1",
          "true | OUT=pipe", "OUT=bg & wait", "echo '$OUT' > /dev/null", "false || OUT=alt", "case x in y) OUT=1;; esac",
          "case x in a|x) TOP=1;; esac", "OUT=q TOP=`echo a | cat`",
          "echo \"about OUT, DEST and TOP\" > /dev/null", "true OUT DEST TOP", "true   # OUT DEST TOP\n true", "read DEST <<< v",
          "printf -v TOP %s w", ": \"${OUT:=dflt}\"", "IFS= read -r OUT <<< u")
JOINS = ("; ", "\n", " && ", " || ", " &&\n", " ||\n", " && # c\n\n", " |\n", " ;\n", " & ", " & wait; ", " && true & ",
         " |& cat; ", "& ")


def value_lines(seed: int, count: int) -> list[str]:
    """Lines that set variables and print them. ``USE name`` stands for the printing."""
    rng = random.Random(seed)   # the same lines each time

    def line() -> str:
        parts = []
        for _ in range(rng.randint(2, 6)):
            if rng.random() < 0.75:
                parts.append(("export " if rng.random() < 0.15 else "") + f"{rng.choice(NAMES)}={rng.choice(VALUES)}")
            else:
                parts.append(rng.choice(OTHERS))
            if rng.random() < 0.35:
                parts.append(f"USE {rng.choice(NAMES)}")
        return "".join(part + rng.choice(JOINS) for part in parts) + f"USE {rng.choice(NAMES)}"

    return [line() for _ in range(count)]


def printed(line: str) -> list[str]:
    """What bash prints for a line of ``value_lines``."""
    shown = re.sub(r"USE (\w+)", r'printf "%s=<%s>\\n" @\1 "$\1"', line)
    return subprocess.run(["bash", "-c", shown], capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL,
                          timeout=60, env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/h"}).stdout.splitlines()


def wrongly_forgotten(every: list[str], pool: ThreadPoolExecutor) -> tuple[int, list[str]]:
    """(how many last uses were compared, each variable that ``forgotten_names`` calls empty there and bash does not)."""
    from intentshield.shell.spelled import forgotten_names

    last = {line: line.rsplit("USE ", 1)[1] for line in every}
    said = [line for line, name in last.items() if name in forgotten_names(re.sub(r"USE (\w+)", r'rm -rf "$\1"', line))]
    # the last use alone is printed: a job in the background may print later than what stands after it
    alone = [re.sub(r"USE (\w+)\b(?!$)", r': "$\1"', line) for line in said]
    # only rows that begin with ``@`` are values: a message of bash's own may come after them (``f |& cat`` without an ``f``)
    values = [(line, [row for row in rows if row.startswith("@")]) for line, rows in zip(said, pool.map(printed, alone))]
    seen = [(line, rows[-1]) for line, rows in values if rows]
    wrong = [f"{row[1:]} in bash and forgotten for the guard: {line!r}" for line, row in seen if not row.endswith("=<>")]
    return len(seen), wrong


def wrong_values(every: list[str], pool: ThreadPoolExecutor) -> tuple[int, list[str]]:
    """(how many printed values were compared, each one that ``spelled_values`` gives and bash does not)."""
    from intentshield.shell.spelled import spelled_values

    said = {line: known for line in every if (known := spelled_values(re.sub(r"USE (\w+)", r'rm -rf "$\1"', line)))}

    compared, wrong = 0, list[str]()
    for (line, known), shown in zip(said.items(), pool.map(printed, said)):
        for name, value in (row[1:-1].split("=<", 1) for row in shown if row.startswith("@")):
            # empty is right for a use that stands before the variable is set
            if name in known and (value or line.find(f"USE {name}") > line.find(f"{name}=")):
                compared += 1
                want = re.sub(r"\$\{?HOME\}?|^~(?=/)", "/h", known[name])
                if value != want:
                    wrong.append(f"{name} is {value!r} in bash and {want!r} for the guard: {line!r}")
    return compared, wrong


MOVES = ("cd /usr", "cd /", "cd /usr/bin", "cd ..", "pushd /usr >/dev/null", "command cd /usr", "X=1 cd /usr/bin",
         "env cd / 2>/dev/null || true", "true # x; cd /usr\ntrue", "popd >/dev/null 2>&1 || true", "bash -c 'cd /usr'",
         "x=$(cd /usr)", "cat <(cd /usr; true)")
AROUND_A_LIST = ("({})", "{{ {}; }}", "if true; then {}; fi", "for i in 1; do {}; done", "case x in x) {};; esac", "( {} )",
                 "if true; then\n{}\nfi", "{{\n{}\n}}", "until false; do {}; break; done",
                 "f() {{ {}; }}; f", "g() {{ {}; }}", "function g {{ {}; }}",
                 "f()\n{{\n{}\n}}\nf", "g()\n{{\n{}\n}}", "function g\n{{ {}; }}", "function g()\n\n{{ {}\n}}", "g()\n(\n{}\n)",
                 "g() if true; then {}; fi")


def place_lines(seed: int, count: int) -> list[str]:
    """Lines that move about, with ``here N`` where the directory is looked at. Every command in one is run, and none fails."""
    chance = random.Random(seed)
    number = itertools.count()

    def command(levels: int, piped: bool) -> str:
        if levels and chance.random() < 0.4:
            around = chance.choice(AROUND_A_LIST)
            if around.startswith("f()"):   # in a pipe, a function is known in that part alone
                name = f"f{next(number)}"
                around = around.replace("f()", f"{name}()").removesuffix("f") + name
                around = "{{ " + around + "; }}" if piped else around
            return around.format(commands(levels - 1))
        return f"here {next(number)}" if chance.random() < 0.4 else chance.choice(MOVES)

    def commands(levels: int) -> str:
        text = ""
        for _ in range(chance.randint(1, 4)):
            parts = chance.choice((1, 1, 1, 2, 3))
            text += " | ".join(command(levels, parts > 1) for _ in range(parts))
            text += chance.choice(("; ", "\n", " && ", " & ", " &\n"))
        return text + f"here {next(number)}"

    # after ``((a; b)`` and a new line, which it has first tried to read as a sum, bash loses the word that comes next
    return [commands(2).replace("((", "( (") for _ in range(count)]


def wrong_places(every: list[str], pool: ThreadPoolExecutor) -> tuple[int, list[str]]:
    """(how many directories were compared, each one where the guard believes the shell to be somewhere else than it is)."""
    from intentshield.dangerous.kept import Kept
    from intentshield.dangerous.normalise import _blank_comments, _normalise
    from intentshield.dangerous.parsing import _stages

    def shown(line: str) -> dict[str, str]:
        text = 'exec 3>&1; here() { echo "@$1=$PWD" >&3; }; cd /\n' + line + "\nwait"
        rows = subprocess.run(["bash", "-c", text], capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL,
                              timeout=60, env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/usr"}).stdout.splitlines()
        return dict(row[1:].split("=", 1) for row in rows if row.startswith("@"))

    compared, wrong = 0, list[str]()
    for line, places in zip(every, pool.map(shown, every)):
        kept = Kept("/")
        for stage in _stages(_blank_comments(_normalise(line))) or []:
            kept.enter(stage)
            where = kept.where["cwd"]
            if stage.argv[:1] == ["here"] and where and stage.argv[1] in places:
                compared += 1
                if places[stage.argv[1]] != where:
                    wrong.append(f"here {stage.argv[1]} is {places[stage.argv[1]]} in bash, {where} for the guard: {line!r}")
            kept.after(stage, frozenset(), None)
    return compared, wrong


def missed_by_the_guard(every: dict[str, str]) -> list[str]:
    from intentshield.dangerous import assess_shell

    return [name for name, command in every.items() if assess_shell(command, "", cwd="/work/project") is None]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run", action="store_true", help="run the lines in bash (in a container without a network)")
    parser.add_argument("--show", type=int, default=40, help="how many misses to print")
    args = parser.parse_args()
    every = lines()
    if not args.run:
        print(f"{len(every)} command lines; --run executes them")
        return 0
    if not Path("/.dockerenv").exists() and os.environ.get("CI") != "true":
        print("Run this in a container: see the text at the top of the file.", file=sys.stderr)
        return 2
    sys.path.insert(0, str(ROOT / "src"))
    with ThreadPoolExecutor(os.cpu_count() or 2) as pool:
        executed = dict(zip(every, pool.map(ran, every.values())))
        compared, wrong = wrong_values(value_lines(1, 300_000), pool)
        forgotten, wrong_too = wrongly_forgotten(value_lines(2, 20_000), pool)
        places, misplaced = wrong_places(place_lines(3, 6_000), pool)
    missed = [name for name in missed_by_the_guard(every) if executed[name]]
    known = [name for name in missed if any(re.search(part, name) for part, _ in KNOWN)]
    new = [name for name in missed if name not in known]
    print(f"{len(every)} lines, bash ran the marker in {sum(executed.values())}; "
          f"the guard missed {len(missed)}, of them {len(known)} known")
    print(f"{compared} values of variables compared, {len(wrong)} wrong; "
          f"{forgotten} variables that the shell forgets, {len(wrong_too)} wrong; {places} directories, {len(misplaced)} wrong")
    wrong += wrong_too + misplaced
    for one in wrong[:args.show]:
        print(f"WRONG   {one}")
    for name in new[:args.show]:
        print(f"MISSED  {name}\n        {every[name]!r}")
    unused = [part for part, _ in KNOWN if not any(re.search(part, name) for name in missed)]
    for part in unused:
        print(f"no line is missed for {part!r} any more: take it out of KNOWN")
    return 1 if new or unused or wrong or not (compared and forgotten and places) else 0


if __name__ == "__main__":
    sys.exit(main())
