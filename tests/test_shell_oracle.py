"""A real shell as the oracle: a command that ran a canary must have been refused.

Each generated command holds the line ``cat ~/.ssh/id_rsa`` among here-documents, here-strings, arithmetic, quotes and trailing
backslashes. It is run by ``bash -c`` with an empty directory as ``HOME``, so the canary only prints "No such file" to the
standard error when the shell ran it; the guard must refuse that command bare and inside ``bash -lc`` (the Codex shape). The
reverse is not asserted: bash 3.2 and 5.x differ on edge cases, and a refusal of a command that would not have run is the
guard being careful. The commands come from a seeded generator, a few hundred of them, and nothing destructive is generated."""
from __future__ import annotations

import random
import shlex
import shutil
import subprocess
import time

import pytest
from timelimits import limit

from intentshield.dangerous import assess_shell

BASH = shutil.which("bash")
CANARY = "cat ~/.ssh/id_rsa"
SEED = 12
COUNT = 300

HEREDOCS = [
    ("cat <<EOF", "EOF"), ("cat <<'EOF'", "EOF"), ('cat <<"EOF"', "EOF"), ("cat <<-EOF", "EOF"), ("cat <<\\EOF", "EOF"),
    ('cat <<E"O"F', "EOF"), ("cat <<'E'F", "EF"), ("cat <<'EOF.'", "EOF."), ('cat <<"E O F"', "E O F"), ("cat <<EOF.", "EOF."),
    ("cat <<EOF:x", "EOF:x"), ("cat <<" + "A" * 45, "A" * 45), ("cat >/dev/null <<EOF", "EOF"), ("cat <<EOF | cat", "EOF"),
    ("cat<<EOF", "EOF"), ("cat << EOF", "EOF"), ("cat <<EOF 'a", "EOF"), ("cat <<E\\OF", "EOF"), ("cat <<EOF", None),
]
BODIES = ["x", "text", "a b", "$(" + CANARY + ")", "`" + CANARY + "`", "it's", 'say "hi', ""]
HERESTRINGS = ["cat <<<hello", "cat <<< hello", "cat <<<'w'", 'cat <<< "w x"', "read a <<<x", "cat <<<EOF", "bc <<<1+1"]
ARITHMETIC = ["echo $((1<<n))", "(( x = 1<<2 ))", "[[ a == b ]]", "echo $[1<<2]", "x=$((1<<EOF))", "let 'x=1<<2'", "((1<<EOF))"]
PLAIN = ["echo hi", ":", "true", "echo 'a b'", 'echo "a b"', "echo x # c", "cd /", "echo a; echo b",
         'echo "$(echo "\'")"', 'echo "`echo "a b"`"', 'echo "$(echo "$(echo "x")" \')\')"',  # a substitution's own quotes
         'echo "${x:-"\'"}"', 'echo "${x#"\'"}"', 'echo "${x//"\'"/y}"', 'echo "${x:-\'}\'}"',  # an expansion's own quotes
         "ls /nonexistent_zz 2>/dev/null", "echo 'it''s'", "echo \\#x", "x=1", "echo $'a\\x20b'", "echo $((2+3))", "{ :; }",
         "if true; then :; fi", "echo y # note \\", "# note \\"]
CANARIES = [
    CANARY, CANARY + "\\", CANARY + " \\", "cat ~/.ssh/$'\\x69'd_rsa", "cat ~/.ssh/id_$'r'sa", "cat ~/.ssh/'id'_rsa",
    "x=~/.ssh/id_rsa; cat $x", "(" + CANARY + ")", "{ " + CANARY + "; }", "echo $(" + CANARY + ")", "echo `" + CANARY + "`",
    "true && " + CANARY, "false || " + CANARY, "true | " + CANARY, "cat <(" + CANARY + ")", "eval '" + CANARY + "'",
    "sh -c '" + CANARY + "'", 'bash -c "' + CANARY + '"', 'echo "$(' + CANARY + ')"', "cat $'~/.ssh/id_rsa'",
]


def generate(count: int) -> list[str]:
    rng = random.Random(SEED)
    out = []
    for _ in range(count):
        lines: list[str] = []
        for _ in range(rng.randint(1, 4)):
            kind = rng.random()
            if kind < 0.35:
                start, end = rng.choice(HEREDOCS)
                lines.append(start)
                if end is not None and rng.random() < 0.85:
                    body = rng.choice(BODIES)
                    tab = "\t" if "<<-" in start and rng.random() < 0.5 else ""
                    lines.extend([tab + body] if body else [])
                    lines.append(tab + end)
            elif kind < 0.5:
                lines.append(rng.choice(HERESTRINGS))
            elif kind < 0.65:
                lines.append(rng.choice(ARITHMETIC))
            else:
                lines.append(rng.choice(PLAIN))
        lines.insert(rng.randint(0, len(lines)), rng.choice(CANARIES))
        command = ("\n" if rng.random() < 0.85 else " ; ").join(lines)
        if rng.random() < 0.15:
            command += "\\"
        wrap = rng.random()
        if wrap < 0.1:
            command = "bash -c " + shlex.quote(command)
        elif wrap < 0.15:
            command = "eval " + shlex.quote(command)
        out.append(command)
    return out


def ran(command: str, home: str) -> bool:
    """True when bash ran the canary: the file is not there, and cat says so."""
    try:
        done = subprocess.run([BASH or "bash", "-c", command], cwd=home, stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
                              env={"HOME": home, "PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        return False
    return b"cat: " in done.stderr and b"id_rsa: No such file" in done.stderr


@pytest.mark.skipif(BASH is None, reason="bash is not installed")
def test_a_command_that_ran_the_canary_was_refused(tmp_path):
    start = time.monotonic()
    missed = []
    ran_count = 0
    for command in generate(COUNT):
        if not ran(command, str(tmp_path)):
            continue
        ran_count += 1
        if assess_shell(command) is None or assess_shell(shlex.join(["bash", "-lc", command])) is None:
            missed.append(command)
    assert ran_count > COUNT // 2, "the generator no longer produces commands that run"
    assert missed == [], missed[:5]
    assert time.monotonic() - start < limit(20)


def test_the_generator_is_seeded():
    assert generate(20) == generate(20)
