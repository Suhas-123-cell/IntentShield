"""Ready-made sets of the user's own rules (``intentshield rule set NAME``): commands that no built-in rule holds, because
ordinary work needs them, and that some users want to be asked about all the same.

A set is written to the rules file as ordinary rules, each with the set's name. So a rule of it can be removed alone, and a later
version of a set changes nothing until it is added again."""
from __future__ import annotations

from .ownrules import MAX_RULES, Rule

# name: (what it is for, the patterns of its command rules)
SETS: dict[str, tuple[str, tuple[str, ...]]] = {
    "git": ("local changes that are thrown away and history that is rewritten", (
        "git checkout -- *", "git checkout .", "git restore *", "git branch -D *", "git branch -df *", "git branch -fd *",
        "git branch -d -f *", "git branch -f -d *", "git branch --delete --force *", "git tag -d *", "git tag --delete *",
        "git commit --am*", "git rebase *",
        "git push --delete *", "git push -d *", "git push :*", "git filter-branch *", "git filter-repo *",
        "git reflog expire *", "git update-ref -d *")),
    "root": ("a command as another user", ("sudo *", "su *", "doas *", "pkexec *", "run0 *")),
    "network": ("a connection to another machine", (
        "ssh *", "scp *", "sftp *", "rsync *:*", "nc *", "ncat *", "netcat *", "socat *", "telnet *", "ftp *")),
    "containers": ("a command in a container, and containers, images and volumes that are removed", (
        "docker run *", "docker container run *", "docker exec *", "docker container exec *", "docker rm *",
        "docker container rm *", "docker rmi *", "docker image rm *", "docker volume rm *", "docker * prune *",
        "docker compose run *", "docker compose exec *", "docker compose down *", "docker compose rm *",
        "docker-compose run *",
        "docker-compose exec *", "docker-compose down *", "podman run *", "podman exec *", "podman rm *", "podman rmi *",
        "kubectl exec *")),
    "packages": ("a package that is installed, added or run from a registry", (   # the lock file's packages too: npm ci
        "npm install *", "npm i *", "npm in *", "npm it *", "npm add *", "npm ci *", "npm exec *", "npx *",
        "pnpm install *", "pnpm i *", "pnpm add *", "pnpm dlx *", "yarn install *", "yarn add *", "yarn global add *",
        "yarn workspace * add *",
        "yarn dlx *", "bun install *", "bun i *", "bun add *", "bunx *", "pip* install *", "pipx run *",
        "python* -m pip install *", "py -m pip install *",
        "uv add *", "uv sync *", "uv pip install *", "uv tool install *", "uv tool run *", "uv run --with *", "uvx *",
        "poetry add *", "conda install *",
        "poetry install *", "cargo add *", "cargo install *", "gem install *", "go get *", "go install *", "brew install *",
        "apt install *", "apt-get install *", "dnf install *", "yum install *", "apk add *")),
    "publish": ("work that goes to others", (
        "git push *", "gh pr create *", "gh pr new *", "gh pr merge *", "gh release create *", "gh release upload *",
        "gh repo create *", "gh gist create *", "npm publish *",
        "pnpm publish *", "yarn publish *", "yarn npm publish *", "bun publish *", "twine upload *", "uv publish *",
        "poetry publish *", "cargo publish *", "gem push *", "docker push *", "docker image push *", "docker compose push *",
        "podman push *")),
}


def rules(name: str, decision: str) -> list[Rule]:
    return [Rule(decision, "command", pattern, set=name) for pattern in SETS[name][1]]


def changed(present: list[Rule], names: list[str], decision: str, remove: bool) -> tuple[list[Rule], str]:
    """(the rules after the sets were added, or removed, and what was done). ``--deny`` turns the asks of a set that is there into
    refusals. The other way round is no way to weaken one by accident: the set must be taken off first."""
    names = list(dict.fromkeys(names))
    left = [rule for rule in present if rule.set not in names]
    if remove:
        gone = len(present) - len(left)
        return left, f"Removed {gone} rules of {', '.join(names)}" if gone else f"No rule of {', '.join(names)} is there"
    if decision == "ask" and (refused := next((r.set for r in present if r.set in names and r.decision == "deny"), "")):
        raise ValueError(f"the set {refused} is there and refuses; take it off first (`--remove`) to be asked")
    new = [rule for name in names for rule in rules(name, decision)]
    if len(left) + len(new) > MAX_RULES:
        raise ValueError(f"with this set there would be more than {MAX_RULES} rules")
    does = f"the hook {'asks about' if decision == 'ask' else 'refuses'} {'; '.join(SETS[name][0] for name in names)}"
    if set(new) <= set(present):
        return present, f"Nothing to add: {does} already"
    return [*left, *new], f"Added {len(new)} rules: {does}"


def listing() -> str:
    lines = ["Ready-made sets of rules. `intentshield rule set NAME` adds one, with --deny as refusals; --remove takes it off."]
    for name, (what, patterns) in SETS.items():
        lines += [f"\n{name}: {what}", *(f"    {pattern}" for pattern in patterns)]
    return "\n".join(lines)
