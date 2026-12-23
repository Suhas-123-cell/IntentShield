"""Commands that act on the machine as a whole: power, all processes, the firewall, where packages come from, and the
credentials a cloud machine is given. Each asks, none refuses. Strings only, nothing is run."""
from __future__ import annotations

import pytest

from intentshield.dangerous import assess_file, assess_shell

NEW_SOURCE = "https://packages.example/simple"


@pytest.mark.parametrize("command", [
    "reboot", "sudo shutdown -h now", "shutdown -r +5", "poweroff", "halt", "init 6", "telinit 0", "systemctl reboot",
    "systemctl --no-wall poweroff", "systemctl isolate rescue.target", "systemctl suspend", "nohup reboot",
    "ssh box.example reboot",
    "kill -9 -1", "kill -s KILL -1", "pkill -9 -u me", "killall -u me", "pkill -9 .", "pkill -f '.*'",
    "iptables -F", "iptables -t nat -F", "ip6tables --flush INPUT", "nft flush ruleset", "nft delete table inet filter",
    "ufw disable",
    "pfctl -d", "pfctl -F all", "setenforce 0", "spctl --master-disable", "csrutil disable", "systemctl stop firewalld",
    "systemctl disable --now ufw.service",
    f"npm config set registry {NEW_SOURCE}", f"npm config set registry={NEW_SOURCE}", f"npm set registry {NEW_SOURCE}",
    f"pnpm config set registry {NEW_SOURCE}", f"npm config set @team:registry {NEW_SOURCE}", "npm config set strict-ssl false",
    f"yarn config set npmRegistryServer {NEW_SOURCE}", f"pip config set global.index-url {NEW_SOURCE}",
    f"pip3 config --user set global.extra-index-url {NEW_SOURCE}", f"gem sources --add {NEW_SOURCE}",
    f"bundle config set mirror.https://rubygems.org {NEW_SOURCE}", f"go env -w GOPROXY={NEW_SOURCE},direct",
    "go env -w GOSUMDB=off", "go env -w GONOSUMDB=*", "go env -w GONOSUMDB=github.com/team/*,*",
    f"python -m pip config set global.index-url {NEW_SOURCE}", f"python3 -I -m pip config set global.index-url {NEW_SOURCE}",
    f"pip3.12 config set global.index-url {NEW_SOURCE}", f"echo registry={NEW_SOURCE} >> ~/.npmrc",
    f"echo \"\"#; echo registry={NEW_SOURCE} >> .npmrc", f"echo '# ours' > .npmrc; echo registry={NEW_SOURCE} >> .npmrc",
    f"printf '# ours\\nregistry={NEW_SOURCE}\\n' > .npmrc",
    f"printf '[global]\\nindex-url = {NEW_SOURCE}\\n' > ~/.config/pip/pip.conf",
    f"echo '@team:registry={NEW_SOURCE}' | tee .npmrc",
    f"cat > ~/.pip/pip.conf <<'EOF'\n[global]\nextra-index-url={NEW_SOURCE}\nEOF",
    f"echo 'npmRegistryServer: \"{NEW_SOURCE}\"' > .yarnrc.yml", f"echo 'registry \"{NEW_SOURCE}\"' >> ~/.yarnrc",
    "npm config set registry 'http://['",
    "pip config set global.index-url 'https://[::1'", "gem sources --add 'http://['",
    "go env -w GOPROXY='http://['", "go env -w GONOSUMDB=github.com/team/* GOSUMDB=off",
    "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/", "nc 169.254.169.254 80",
    "curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
    "curl 'http://metadata.google.internal/computeMetadata/v1/?recursive=true' -H 'Metadata-Flavor: Google'",
    "chown other ~/.ssh/id_rsa", "chgrp staff ~/.aws/credentials", "chattr -i ~/.aws/credentials", "chmod 644 ~/.ssh/id_rsa",
    "chmod g+r ~/.ssh/id_ed25519", "setfacl -m u:other:r ~/.docker/config.json", "setfacl -m u:web:rw /var/run/docker.sock",
    "cp x.conf /etc/ld.so.conf.d/x.conf",
])
def test_a_command_on_the_whole_machine_is_asked_about(command):
    hit = assess_shell(command)
    assert hit is not None and hit.decision == "ask", command


@pytest.mark.parametrize("command", [
    "shutdown -c", "shutdown --help", "reboot --help", "systemctl status reboot.target", "systemctl restart nginx",
    "systemctl stop nginx", "npm init -y", "terraform init", "git init", "echo reboot", "git commit -m 'reboot the parser'",
    "kill 4242", "kill -9 4242", "kill -1 4242", "kill %1", "kill -l", "pkill node", "pkill -u me node", "killall node",
    "iptables -L -n", "nft list ruleset", "ufw status", "pfctl -s rules", "getenforce", "csrutil status",
    "npm config get registry", "npm config set registry https://registry.npmjs.org/",
    "npm config set registry http://localhost:4873", "pip config set global.extra-index-url https://download.pytorch.org/whl/cpu",
    "npm config set @team:registry https://npm.pkg.github.com", "npm config set fund false", "pip config list", "gem sources",
    "bundle config set path vendor/bundle", "go env -w GOPROXY=https://proxy.golang.org,direct", "go env -w GOFLAGS=-mod=mod",
    "go env GOPROXY", "go env -w GONOSUMDB=github.com/team/*",
    f"printf '# index-url = {NEW_SOURCE}\\n' >> pip.conf",
    f"cat >> .npmrc <<'EOF'\n# registry={NEW_SOURCE}\nsave-exact=true\nEOF",
    f"cat >> .npmrc <<'EOF'\n# old mirror; registry={NEW_SOURCE}\nsave-exact=true\nEOF",
    f"echo '# old & gone | registry={NEW_SOURCE}' >> .npmrc",
    "echo save-exact=true >> .npmrc", "echo registry=https://registry.npmjs.org/ > .npmrc", "python -m pip install x",
    f"echo registry={NEW_SOURCE} >> notes.md", "python3 -m pip config list", "pipx list",
    f"python -m http.server; echo pip config set global.index-url {NEW_SOURCE}",
    "npm install --registry https://packages.example", "grep -rn 169.254.169.254 src",
    "curl http://169.254.169.254/latest/meta-data/instance-id", "chmod 600 ~/.ssh/id_rsa", "chmod 700 ~/.ssh",
    "chmod 644 ~/.ssh/id_rsa.pub", "chown $USER ~/.ssh/id_rsa", "chmod +x run.sh", "setfacl -m u:me:rwx build",
])
def test_ordinary_commands_beside_them_are_not(command):
    assert assess_shell(command) is None, command


@pytest.mark.parametrize("path, text, expected", [
    ("/work/app/.npmrc", f"registry={NEW_SOURCE}\n", "ask"), ("/work/app/.npmrc", "engine-strict=true\n", None),
    ("~/.config/pip/pip.conf", f"[global]\nindex-url = {NEW_SOURCE}\n", "ask"),
    ("/work/app/README.md", f"registry={NEW_SOURCE}", None),
    ("/work/app/.npmrc", f"# old mirror; registry={NEW_SOURCE}\nsave-exact=true\n", None),
    ("/work/app/pip.conf", f"[global]\n# old; index-url = {NEW_SOURCE}\n", None),
    ("/work/app/.npmrc", "registry=https://registry.npmjs.org/\n@team:registry=https://npm.pkg.github.com\n", None),
])
def test_a_file_that_names_another_source_is_asked_about_when_it_is_written(path, text, expected):
    assert getattr(assess_file(path, text, write=True), "decision", None) == expected


def test_the_reason_names_the_new_source_of_the_packages():
    hit = assess_shell(f"npm config set registry {NEW_SOURCE}")
    assert hit is not None and NEW_SOURCE in hit.reason and hit.rule == "machine"


@pytest.mark.parametrize("command, decision", [
    (f"Set-Content -Path ~/.config/pip/pip.conf -Value 'index-url = {NEW_SOURCE}'", "ask"),
    ("Set-Content -Path ~/.config/pip/pip.conf -Value 'timeout = 60'", None),
])
def test_so_is_a_package_source_that_powershell_writes(command, decision):
    hit = assess_shell(command, powershell=True)
    assert (hit and hit.decision) == decision


def test_a_write_to_a_credential_file_is_not_called_a_read():
    for hit in (assess_shell("Set-Content -Path ~/.npmrc -Value x", powershell=True), assess_shell("echo x | tee ~/.npmrc")):
        assert hit is not None and hit.reason == "the command writes to ~/.npmrc, a credential file."
    read = assess_shell("head -n 3 ~/.npmrc")
    assert read is not None and read.reason == "head reads ~/.npmrc, a credential file."
