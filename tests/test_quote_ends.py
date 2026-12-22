"""Where a double-quoted string, a ``$(...)`` and a ``${...}`` inside one end, as bash reads them. A wrong end hides the command
after it, or takes the text of a string for a command."""
from __future__ import annotations

import shutil
import subprocess
import sys

import pytest

from intentshield.dangerous import assess_shell
from intentshield.dangerous.quotes import NESTED_QUOTES, _brace_end, _double_quote_end, _substitution_end

DEEP = "$(" * 7 + 'echo "x"' + ")" * 7

# the inside of each construct; its end is the character after it
STRINGS = [
    "plain", r"a \" b", '$(echo "a")', '$(echo "$(echo "b")")',
    '$(echo "$(echo ")")")', '$(echo ")")', "$(echo ')\"')", "`echo \"a\"`", '${x:-"a"}',
    "${x:-'\"'}", '${x:-"${y:-"b"}"}', "$(echo $'it\\'s \"')",
    '$(echo a # a " and a )\n)', '$(printf %s \\")', '$( (echo "a"); echo "b")',
    "${x:-`echo \"}\"`}", "${x:-$(echo \"}\")}", "it's", DEEP,
]


@pytest.fixture(autouse=True)
def nested():
    token = NESTED_QUOTES.set(True)
    yield
    NESTED_QUOTES.reset(token)


@pytest.mark.parametrize("inside", STRINGS)
def test_a_double_quoted_string_ends_where_bash_ends_it(inside):
    text = f'"{inside}" ; echo "next"'
    assert _double_quote_end(text, 1) == len(inside) + 1
    bash = shutil.which("bash")
    old = sys.platform == "darwin" and " # " in inside   # the bash 3.2 of macOS reads the quotes in such a comment
    if bash and not old:   # one word and nothing after it: bash agrees that the string is whole
        assert subprocess.run([bash, "-n", "-c", f'echo "{inside}"'], capture_output=True).returncode == 0


@pytest.mark.parametrize("inside", [
    "echo a", "echo (a)", "echo ')'", 'echo ")"', r"echo \)", "echo $'\\')'", "echo a # not )\n", "echo a#b",
    'echo "$(echo ")")"',
    "# only a )\necho b",
])
def test_a_substitution_ends_at_its_own_parenthesis(inside):
    assert _substitution_end(f"$({inside}) next)", 2, 0) == len(inside) + 2


@pytest.mark.parametrize("inside", ["x", "x:-'}'", 'x:-"}"', r"x:-\}", "x:-`echo }`", "x:-$(echo })", "x:-${y:-}",
                                    "x:-'\"}'"])
def test_an_expansion_ends_at_its_own_brace(inside):
    assert _brace_end(f"${{{inside}}} next}}", 2, 0) == len(inside) + 2


def test_a_construct_that_nothing_ends_runs_to_the_end_of_the_text():
    for end, text in ((_double_quote_end, '"a'), (_substitution_end, "$(a"), (_brace_end, "${a"), (_brace_end, "${a'}"),
                      (_substitution_end, "$(a ')"), (_brace_end, '${a"}')):
        assert end(text, 1 if text[0] == '"' else 2, 0) == len(text), text


def test_a_command_between_two_such_strings_is_read():
    """Without the quotes of the ``${...}``, the three lines are one long string, and the read of the key is text in it."""
    string = """echo "${x:-'"}'}\""""
    hit = assess_shell(f"{string}\ncat ~/.ssh/id_rsa\n{string}")
    assert hit is not None and hit.decision == "deny"
