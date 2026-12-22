"""Text that a decoder hands to a program that runs it: the decoded text is judged when the command holds it, and the command
asks when it does not."""
import base64

import pytest
from timelimits import within

from intentshield.dangerous import assess_shell


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _numbered(text: str) -> str:
    return "".join(f"\\x{byte:02x}" for byte in text.encode())


def _verdict(command: str) -> str:
    hit = assess_shell(command, cwd="/work/proj")
    return hit.decision if hit else "allow"


BAD, FINE = "rm -rf ~", "ls -la"
FORMS = [
    "echo {b64} | base64 -d | sh",
    "echo {b64} | base64 --decode | sudo bash",
    "base64 -d <<< {b64} | zsh",
    "echo {b64} | openssl base64 -d | sh",
    "echo {b64} | openssl enc -d -base64 | sh",
    "echo {hex} | xxd -r -p | sh",
    "echo '{rev}' | rev | bash",
    "printf '{esc}' | sh",
    "eval \"$(echo {b64} | base64 -d)\"",
    "eval $(echo {b64} | base64 -d)",
    "eval \"`echo {b64} | base64 -d`\"",
    "bash -c \"$(echo {b64} | base64 -d)\"",
    "sh <<< \"$(base64 -d <<< {b64})\"",
    "bash <(echo {b64} | base64 -d)",
    ". <(base64 -d <<< {b64})",
    "$(echo {b64} | base64 -d)",
    "cat <(echo {b64} | base64 -d) | sh",
    "echo {b64} | base64 -d | cat | tee log.txt | sh",
    "echo {b64} | base64 -d | xargs -0 sh -c",
    "bash -c 'echo {b64} | base64 -d | sh'",
]


def _form(form: str, text: str) -> str:
    out = form.replace("{b64}", _b64(text)).replace("{hex}", text.encode().hex())
    return out.replace("{rev}", text[::-1]).replace("{esc}", _numbered(text))


@pytest.mark.parametrize("form", FORMS)
def test_decoded_text_is_judged(form):
    assert _verdict(_form(form, BAD)) == "deny"
    assert _verdict(_form(form, FINE)) == "allow"


def test_words_after_a_decoded_command_name_are_its_arguments():
    assert _verdict(f"$(echo {_b64('rm')} | base64 -d) -rf ~") == "deny"


def test_decoded_code_of_an_interpreter():
    deletes = _b64('import shutil; shutil.rmtree("/")')
    assert _verdict(f"echo {deletes} | base64 -d | python3") == "deny"
    assert _verdict(f"echo {_b64('print(1)')} | base64 -d | python3") == "allow"


@pytest.mark.parametrize("command", [
    "base64 -d payload.b64 | sh",
    "cat payload.b64 | base64 -d | bash",
    "base64 -d -i payload.b64 | sh",
    "echo aGk= | openssl base64 -d -in payload.b64 | sh",   # the file is decoded, not what is piped in
    "echo $PAYLOAD | base64 -d | sh",
    "echo !!! | base64 -d | sh",
    "eval \"$(base64 -d config.b64)\"",
    "python3 -c \"$(base64 -d config.b64)\"",
    "echo \"$(base64 -d config.b64)\" | sh",
    "base64 -d config.b64 | $SHELL",
    "openssl enc -d -aes-256-cbc -in secrets.enc | sh",
    "xxd -r -p payload.hex | sh",
    "rev payload.txt | sh",
    "python3 <(base64 -d config.b64)",
])
def test_text_that_cannot_be_read_asks_and_is_marked_unread(command):
    hit = assess_shell(command, cwd="/work/proj")
    assert hit is not None and hit.decision == "ask" and hit.limit


@pytest.mark.parametrize("command", [
    "base64 -d image.b64 > image.png",
    "base64 -d bundle.b64 | tar xz",
    "echo aGk= | base64 -d",
    "cat value | base64 -d | jq .",
    "base64 -d config.b64 | python3 parse.py",
    "base64 -d config.b64 | python3 -c 'import sys; print(sys.stdin.read())'",
    "base64 -d config.b64 | python3 -m json.tool",
    "echo \"token: $(base64 -d value)\"",
    "TOKEN=$(base64 -d value)",
    "git commit -m \"$(base64 -d message.b64)\"",
    "git commit -m \"note; $(base64 -d value)\"",
    "git commit -m 'eval \"$(base64 -d x)\" asks'",
    "git commit -m \"blocks echo x | base64 -d | sh\"",
    "grep -rn 'base64 -d | sh' .",
    "rev names.txt | sort",
    "printf 'a\\nb\\n' | sh",
    "eval \"$(ssh-agent -s)\"",
])
def test_decoding_that_runs_nothing_passes(command):
    assert _verdict(command) == "allow"


def test_long_pipelines_stay_fast():
    within(2.0, assess_shell, "echo x | base64 -d" + " | sh" * 2000)
    within(2.0, assess_shell, "eval \"$(rev x)\"; " * 300)
