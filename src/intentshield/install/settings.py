"""``install`` and ``uninstall``: the hooks in a harness's settings file."""
from __future__ import annotations

import getpass
import json
import re
import shlex
import time
import tomllib
from collections.abc import Callable
from pathlib import Path

from intentshield import translation

# ``records._write``, ``records._json_text`` and ``hooks.executable`` are called through their modules, not imported by name, so a
# name patched on the ``intentshield.install`` package (see its ``__init__``) is the one used here.
from . import hooks, opencode, plugin, records
from .hooks import (
    _HOOK,
    HARNESSES,
    _our_commands,
    _refuse_ephemeral,
    _say_what_was_replaced,
    codex_toml,
    hook_command,
    hook_entries,
    merge_hooks,
    relocated_config_advice,
    relocated_config_dir,
    remove_hooks,
    settings_path,
)
from .judgekey import ensure_judge_key
from .records import (
    _BY_HAND_UNINSTALL,
    _backup_holds_servers,
    _backup_path,
    _exact_text,
    _keep_original,
    _missing_dirs,
    _note_created_dirs,
    _read_json,
    _record_install,
    _remove_created_dir,
    _undone_text,
    _undone_toml,
)
from .textedit import _TOML_BEGIN, _TOML_END, _strip_toml_block


def _keep_original_of_user_file(path: Path, home: Path | None, dry_run: bool) -> None:
    """Keeps the file's original text before the first install. A file that an earlier install recorded and left no backup of is
    one that install made (it had no original), so it is not kept as one: uninstall must still tell that it created the file."""
    if records.installed_at(path, home) is None:
        _keep_original(path, home, dry_run)


def install(harness: str, scope: str = "user", review: str | None = None, hook: str | None = None,
            dry_run: bool = False, home: Path | None = None, cwd: Path | None = None,
            judge: str | None = None, api_key: str | None = None,
            ask: Callable[[str], str] = getpass.getpass,
            judge_outputs: bool = False, builtin_tools: bool = False, gemini_ask: bool = False,
            judge_url: str | None = None, translate: bool = True, allow_ephemeral: bool = False,
            log_only: bool = False, infra_rules: bool = True) -> Path:
    """Register the hooks in the harness's settings file. Returns the file touched. With ``translate`` (the default) the hooks
    that check a call carry the hook's own deadline and the fail-closed launcher (translation.py), and the harness's version
    is recorded for the hook. With ``log_only`` the hooks record what they would answer and block nothing: they carry
    --log-only, no deadline and no launcher, and the settings that refuse a call when a hook fails are left out."""
    path = settings_path(harness, scope, home, cwd)
    legacy = legacy_project_settings(harness, cwd) if scope == "project" else None
    if legacy is not None and _holds_our_hooks(legacy):
        # Both files are read by Claude Code, so a hook left in the shared one would run next to the new one.
        _uninstall_file(harness, legacy, dry_run, home)
    hook = hook or hooks.executable(_HOOK)
    _refuse_ephemeral(hook, "hook command", dry_run, allow_ephemeral)
    command = hook_command(harness, hook, review, judge, judge_outputs, builtin_tools, gemini_ask,
                           deadline=translation.DEFAULT_DEADLINE_S if translate and not log_only else None, log_only=log_only,
                           infra_rules=infra_rules)
    if judge:  # after the spec is checked, so a refused --judge stores nothing; a dry run checks the same, stores nothing
        ensure_judge_key(judge, home, api_key, ask, judge_url, dry_run=dry_run)
    elif judge_url:
        raise ValueError("--judge-url is for --judge custom only")
    if harness == "codex":
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        try:
            tomllib.loads(text)  # refuse to append to a file Codex could not read either
        except tomllib.TOMLDecodeError as exc:
            if dry_run:  # the error below points at this output, so it must not end with nothing printed
                print(f"--- would add to {path} (not written: the file does not parse, so merge this block by hand)\n"
                      f"{codex_toml(command, builtin_tools, translate, log_only)}", end="")
            raise ValueError(f"{path} is not valid TOML ({exc}); Codex CLI cannot read it either. Fix it, then run `intentshield "
                             "install codex` again (`--dry-run` prints the block it adds)") from None
        stripped, had_block = _strip_toml_block(text)  # replace an earlier block instead of stacking a second
        block = codex_toml(command, builtin_tools, translate, log_only)
        new = (stripped.rstrip("\n") + "\n\n" if stripped.strip() else "") + block
        _refuse_clashing_hooks(path, text, new,
                               codex_toml(command, builtin_tools, translate, log_only) if dry_run else "")
        if new == text:
            print(f"already installed: {path}")
            return path
        if had_block:
            block = text[text.find(_TOML_BEGIN):text.find(_TOML_END)]
            _say_what_was_replaced([json.loads(c) for c in re.findall(r'^command = (".*")\s*$', block, re.M)], command,
                                   harness, scope, dry_run)
        _keep_original_of_user_file(path, home, dry_run)
        made = _missing_dirs(path)
        records._write(path, new, dry_run)
        if not dry_run:
            _record_install(path, home, time.time())
            _note_created_dirs(made, home)
    elif harness == "opencode":
        if not _install_plugin(path, command, builtin_tools, log_only, home, dry_run):
            print(f"already installed: {path}")
            return path
    else:
        existed = path.exists()
        try:
            current = _read_json(path, records._BY_HAND_DRY_RUN if dry_run else records._BY_HAND_HOOKS)
            previous = _our_commands(current)
            settings, changed = merge_hooks(current, hook_entries(harness, command, builtin_tools, translate, log_only))
        except ValueError as exc:
            if isinstance(exc, json.JSONDecodeError):
                if dry_run:  # the error below points at this output, so it must not end with nothing printed
                    print(f"--- would add to {path} (not written: the file does not parse, so merge these entries by hand)\n"
                          + records._json_text({"hooks": hook_entries(harness, command, builtin_tools, translate, log_only)}),
                          end="")
                raise records._NotJSON(str(exc).replace("install <harness>", f"install {harness}"), exc) from None
            if str(path) in str(exc):
                raise
            raise ValueError(f"{path}: {exc}") from None
        if not changed:
            print(f"already installed: {path}")
            return path
        if previous:
            _say_what_was_replaced(previous, command, harness, scope, dry_run)
        if harness in ("cursor", "copilot") and not existed:  # a file they wrote already has it; uninstall restores theirs
            settings.setdefault("version", 1)
        _keep_original_of_user_file(path, home, dry_run)
        made = _missing_dirs(path)
        records._write(path, records._json_text(settings), dry_run)
        if not dry_run:
            _record_install(path, home, time.time())
            _note_created_dirs(made, home)
    print(f"{'would install' if dry_run else 'installed'} {harness} hooks in {path}")
    if scope == "user" and (moved := relocated_config_dir(harness, home)):
        print(relocated_config_advice(harness, *moved, path))
    if translate and not dry_run:
        # --gemini-ask does nothing without --builtin-tools
        _record_version(harness, home, gemini_ask and builtin_tools, log_only)
    if harness == "codex" and (switched_off := codex_hooks_switched_off(path)):
        print(f"warning: {path} has `{switched_off} = false` under [features], which can switch Codex's hooks off, so these "
              "hooks may not run. Remove that line or set it to true.")
    _say_conditions(harness, scope, path, dry_run)
    _say_reach(harness, builtin_tools, gemini_ask, infra_rules)
    if log_only:
        print(f"log-only: nothing is blocked. The hooks {'would ' if dry_run else ''}record what they would have asked about or "
              "refused; read it with `intentshield log`. To enforce, run this install again without --log-only.")
    if not dry_run:
        program = translation._PROCESS.get(harness, harness)  # Cursor's command line program is `cursor-agent`
        print(f"Next: {NEXT_STEP.format(harness=program)} Until the harness has run a hook, `doctor` says \"no hook has run "
              "yet\" as a warning: that is expected right after an install.")
    return path


def _install_plugin(path: Path, command: str, builtin_tools: bool, log_only: bool, home: Path | None, dry_run: bool) -> bool:
    """Writes OpenCode's plugin, replacing one of IntentShield's; False when it is there as it would be written. A file of the
    same name that is not IntentShield's is left alone."""
    old = opencode.read_plugin(path)
    if old is None and path.exists():
        raise ValueError(f"{path} exists and is not IntentShield's plugin, so it is left alone. Move it aside (or rename it), "
                         "then run the command again")
    new = opencode.plugin_text(command, builtin_tools, log_only)
    if old == new:
        return False
    if old is not None:
        _say_what_was_replaced([opencode.command_of(old)], command, "opencode",
                               "project" if path.parent.parent.name == ".opencode" else "user", dry_run)
    made = _missing_dirs(path, levels=3)   # ``.config/opencode/plugins``
    records._write(path, new, dry_run)
    if not dry_run:
        _record_install(path, home, time.time())
        _note_created_dirs(made, home)
    return True


def _remove_plugin(path: Path, dry_run: bool, home: Path | None) -> Path:
    """Removes OpenCode's plugin when it is IntentShield's, and the folders that ``install`` made for it."""
    if opencode.read_plugin(path) is None:
        print(f"nothing to remove: {path}" + (" (it is not IntentShield's plugin, so it is left alone)" if path.exists() else ""))
        return path
    if not dry_run:
        path.unlink()
        _record_install(path, home)
        for directory in (path.parent, path.parent.parent, path.parent.parent.parent):   # ``.config/opencode/plugins``
            _remove_created_dir(directory, home)
    print(f"{'would remove' if dry_run else 'removed'} {path}")
    return path


def _say_conditions(harness: str, scope: str, path: Path, dry_run: bool) -> None:
    """What must hold before the harness runs the hooks written, and that a project's file is for this machine only."""
    if harness == "codex":
        # Measured 2026-10-29 with Codex CLI 0.165: hooks nobody has trusted are skipped, and the
        # session runs unguarded with no warning from Codex.
        print("Codex runs a new hook only after you trust it: start `codex` once and approve the IntentShield "
              "hooks when it asks. Until then Codex is NOT guarded by them.")
    if harness == "opencode":
        print("OpenCode loads plugins when it starts, so restart a running OpenCode. `opencode --pure` runs without them. A "
              "plugin cannot ask the user, so what would be an ask is a refusal.")
    if harness == "copilot" and scope == "project":
        print("Copilot CLI runs the hooks of a project only in a folder that you have trusted (it asks when you start `copilot` "
              "there). Until then it is NOT guarded by them.")
    if scope == "project" and not dry_run:
        print(f"note: {path} now holds absolute paths of this machine (the hook command): do not commit it, and do not share it "
              "with a team that has the tools elsewhere.")


_CODEX_EVENTS = ("UserPromptSubmit", "PreToolUse", "PostToolUse")
_EVENT = "|".join(_CODEX_EVENTS)
_INLINE_HOOKS = re.compile(rf"^\s*(?:(hooks)\s*=|(?:hooks\s*\.\s*)?({_EVENT})\s*=|\[\s*hooks\s*\.\s*({_EVENT})\s*\])")


def _refuse_clashing_hooks(path: Path, text: str, new: str, block: str) -> None:
    """Refuses ``new`` (``text`` with our block added) when it does not parse because ``hooks`` is already written in a form that
    ``[[hooks.EVENT]]`` tables cannot sit beside. ``block`` is printed first on a dry run."""
    try:
        tomllib.loads(new)
    except tomllib.TOMLDecodeError:
        if block:
            print(f"--- would add to {path} (not written: it clashes with the hooks already in the file)\n{block}", end="")
        raise ValueError(_inline_hooks_advice(path, text)) from None


def _inline_hooks_advice(path: Path, text: str) -> str:
    """What to change in a Codex ``config.toml`` whose ``hooks`` are written as inline values or as one table, which the
    ``[[hooks.EVENT]]`` tables of IntentShield cannot sit beside."""
    for number, line in enumerate(text.splitlines(), 1):
        if match := _INLINE_HOOKS.match(line):
            event = match.group(2) or match.group(3)
            what, tables = (f"hooks.{event}", f"[[hooks.{event}]]") if event else ("hooks", "[[hooks.EVENT]]")
            return (f"{path}, line {number}: the file already defines {what} as an inline value or a single table, and "
                    f"IntentShield adds {tables} tables, which cannot sit beside it. Convert it to {tables} tables (or move "
                    "it out of the file), then run `intentshield install codex` again (`--dry-run` prints the block it adds)")
    return (f"{path}: the hooks already in the file clash with the [[hooks.EVENT]] tables IntentShield adds. Write each hook "
            "as a [[hooks.EVENT]] table (or move them out of the file), then run `intentshield install codex` again "
            "(`--dry-run` prints the block it adds)")


def _say_reach(harness: str, builtin_tools: bool, gemini_ask: bool, infra_rules: bool = True) -> None:
    """What the hooks written cover: MCP calls only, unless ``--builtin-tools`` adds the harness's own tools."""
    if builtin_tools and infra_rules:
        print("The hooks also ask about commands that delete infrastructure or data (terraform destroy, kubectl delete, cloud "
              "deletes, DROP TABLE given to a database client) or publish a package; --no-infra-rules turns that off. Rules "
              "and limits: "
              "https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/rules.md#the-infrastructure-and-database-rules")
    if builtin_tools:
        return
    if gemini_ask:
        print("--gemini-ask has no effect on shell commands without --builtin-tools (nothing checks them), and Gemini CLI "
              "always refuses an ask about an MCP call.")
    print("This guards MCP calls only, not the shell or the file tools. To guard those too: "
          f"intentshield install {harness} --builtin-tools")


def _record_version(harness: str, home: Path | None, gemini_ask: bool, log_only: bool = False) -> None:
    """Reads the harness's version (it can take up to 20 s) and says what was found. Only Claude Code, and Gemini CLI with
    --gemini-ask, send an ask as a prompt by the version; for the others it changes no verdict."""
    program = translation._PROCESS.get(harness, harness)  # Cursor's command line program is `cursor-agent`
    print(f"reading the version of {harness} (`{program} --version`, up to 20 s) ...", flush=True)
    seen = translation.probe_and_record(harness, home)
    if seen:
        print(f"{harness} version {'.'.join(map(str, seen))} found and recorded, so the hook answers in the way that "
              "version expects (`intentshield doctor` shows what is measured)")
        return
    it = "it" if program == harness else f"`{program}`"
    why = f"{it} is not on PATH, or its --version printed no number or did not answer within 20 s"
    if log_only and (harness == "claude" or (harness == "gemini" and gemini_ask)):
        print(f"IntentShield could not read the version of {harness} ({why}). Without it a call that would normally ask you is "
              f"recorded as a refusal in the log, and nothing is blocked because of --log-only. Put {it} on PATH and run "
              "`intentshield doctor` to record the version.")
    elif harness == "claude" or (harness == "gemini" and gemini_ask):
        print(f"IntentShield could not read the version of {harness} ({why}), so a call that would normally "
              f"ask you is blocked instead, which is the safe side. Put {it} on PATH and run `intentshield doctor` to "
              "record the version.")
    else:
        print(f"IntentShield could not read the version of {harness} ({why}). The hook's verdicts for {harness} do not "
              f"depend on it, so nothing changes; `intentshield doctor` records it once {it} is on PATH.")


def codex_hooks_switched_off(path: Path) -> str:
    """The name of the ``[features]`` flag (``codex_hooks`` or ``hooks``) that is false in Codex's config file, or "". Codex's
    feature flags can switch its hooks off, and then the hooks installed here do not run."""
    try:
        features = tomllib.loads(path.read_text(encoding="utf-8")).get("features")
    except (OSError, ValueError):
        return ""
    if isinstance(features, dict):
        return next((name for name in ("codex_hooks", "hooks") if features.get(name) is False), "")
    return ""


def client_config_files(home: Path, cwd: Path) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
    """(user files, project files): the MCP client config files ``doctor`` reads, those of the user's home and those of the
    current directory. A server wrapped in any other file is not found by it."""
    theirs, ours = opencode.config_files(home, str(cwd))
    user = (home / ".claude.json", home / ".cursor" / "mcp.json", home / ".gemini" / "settings.json",
            home / ".codex" / "config.toml", home / ".copilot" / "mcp-config.json", *theirs, *hooks.relocated_client_files(home))
    project = (cwd / ".mcp.json", cwd / ".cursor" / "mcp.json", cwd / ".gemini" / "settings.json", cwd / ".vscode" / "mcp.json",
               cwd / ".github" / "mcp.json", *ours)
    # in the home directory, a file of the "project" is the user's
    return tuple(dict.fromkeys(user)), tuple(path for path in dict.fromkeys(project) if path not in user)


def legacy_project_settings(harness: str, cwd: Path | None = None) -> Path | None:
    """The shared ``.claude/settings.json`` of the project, where 0.4.3 and earlier wrote Claude Code's project-scope hooks (now
    ``settings.local.json``); None for any other harness."""
    return (cwd or Path.cwd()) / ".claude" / "settings.json" if harness == "claude" else None


def _holds_our_hooks(path: Path) -> bool:
    try:
        return path.exists() and bool(_our_commands(_read_json(path)))
    except ValueError:
        return False


def has_settings_hooks(harness: str, home: Path | None, cwd: Path | None) -> bool:
    """A user or project settings file of ``harness`` holds IntentShield's hooks, as ``install`` writes them."""
    paths = [settings_path(harness, scope, home, cwd) for scope in (("user",) if harness == "codex" else ("user", "project"))]
    legacy = legacy_project_settings(harness, cwd)
    return any(_holds_hooks_of(harness, path) for path in [*paths, *([legacy] if legacy else [])])


def _say_plugin(home: Path | None, cwd: Path | None) -> None:
    """``uninstall claude`` removes what ``install`` wrote: a plugin is Claude Code's to remove, so say how."""
    for found in plugin.enabled_plugins(home or Path.home(), cwd or Path.cwd()):
        print(f"IntentShield is also enabled as the plugin {found.key} (in {found.settings}), which this command leaves; "
              f"remove it with `{plugin.how_to_remove(found)}`.")


def uninstall(harness: str, scope: str = "user", dry_run: bool = False,
              home: Path | None = None, cwd: Path | None = None) -> Path:
    path = settings_path(harness, scope, home, cwd)
    legacy = legacy_project_settings(harness, cwd) if scope == "project" else None
    if legacy is not None and _holds_our_hooks(legacy):
        _uninstall_file(harness, legacy, dry_run, home)  # a hook an earlier version put in the shared file
    done = _uninstall_file(harness, path, dry_run, home)
    if harness == "claude":
        _say_plugin(home, cwd)
    if scope == "user":
        # uninstall works on the file the harness reads in this environment, so the others stay until it is run there
        for line in (f"IntentShield's hooks for {harness} are also in {other}; run `intentshield uninstall {harness}` {how} to "
                     "remove them." for other, how in installs_elsewhere(harness, path, home)):
            print(line)
    if not dry_run:
        _forget_versions_when_nothing_is_installed(home, cwd)
    return done


def _forget_versions_when_nothing_is_installed(home: Path | None, cwd: Path | None) -> None:
    """Removes ``~/.intentshield/harness-versions.json`` (what the hooks read to choose their replies) once no harness has
    IntentShield's hooks in its user or project settings file. A record of a version that nothing uses is not left behind; one
    that may still be used stays."""
    scopes = [(h, scope) for h in HARNESSES for scope in (("user",) if h == "codex" else ("user", "project"))]
    if any(_holds_hooks_of(h, settings_path(h, scope, home, cwd)) for h, scope in scopes):
        return
    if plugin.enabled_plugins(home or Path.home(), cwd or Path.cwd()):   # its hooks read the record too
        return
    try:
        translation._cache(home).unlink(missing_ok=True)
    except OSError:  # a record for the hooks' speed only
        pass


def _runs_hook_for(command: str, harness: str) -> bool:
    """Whether ``command`` (``intentshield-hook claude ...``) is the hook of ``harness``, not of another one."""
    try:
        argv = shlex.split(command)
    except ValueError:
        return False
    return argv[1:2] == [harness]


def _holds_hooks_of(harness: str, path: Path) -> bool:
    """``path`` exists and holds IntentShield's hooks for ``harness``: a block of the Codex TOML, or entries of a JSON file.
    Claude Code and Gemini CLI both name their file ``settings.json``, so the harness the command names must be the one asked."""
    try:
        if harness == "opencode":
            return opencode.read_plugin(path) is not None
        if harness == "codex":
            return _TOML_BEGIN in path.read_text(encoding="utf-8")
        return path.exists() and any(_runs_hook_for(c, harness) for c in _our_commands(_read_json(path)))
    except (OSError, ValueError):
        return False


def installs_elsewhere(harness: str, path: Path, home: Path | None) -> list[tuple[Path, str]]:
    """Each other user settings file of ``harness`` that holds IntentShield's hooks, with the environment that reads it
    (``with CODEX_HOME=...``): the usual file when ``CLAUDE_CONFIG_DIR`` or ``CODEX_HOME`` names another directory, and each
    directory an earlier ``install`` recorded when it does not."""
    variable = hooks._CONFIG_DIR_VARIABLE.get(harness)
    if not variable:
        return []
    usual = (home or Path.home()) / hooks._DEFAULT_CONFIG_DIR[harness] / hooks._USER_FILE[harness]
    try:
        recorded = [Path(p) for p in json.loads(records._installs_path(home).read_text(encoding="utf-8"))]
    except (OSError, ValueError, TypeError):
        recorded = list[Path]()
    found = []
    for other in dict.fromkeys([usual, *(p for p in recorded if p.name == path.name)]):
        try:
            same = other.resolve() == path.resolve()
        except (OSError, RuntimeError):
            same = True
        if same or not _holds_hooks_of(harness, other):
            continue
        moved_to = other.parents[2] if harness == "opencode" else other.parent
        found.append((other, f"without {variable}" if other == usual else f"with {variable}={moved_to}"))
    return found


def _uninstall_file(harness: str, path: Path, dry_run: bool, home: Path | None) -> Path:
    if not path.exists():
        print(f"nothing to remove: {path}")
        return path
    if harness == "opencode":
        return _remove_plugin(path, dry_run, home)
    backup = _backup_path(path, home)  # this install is being undone either way
    existed_before = backup.exists()  # the file was there before the first install: it is put back, not deleted
    if harness == "codex":
        text, changed = _strip_toml_block(_exact_text(path))
        if changed:
            text, _ = _undone_toml(path, text, home)
    else:
        settings, changed = remove_hooks(_read_json(path, _BY_HAND_UNINSTALL))
        text, _ = _undone_text(path, settings, home)
    if not changed:
        print(f"nothing to remove: {path}")
        return path
    emptied = not text.strip() or text.strip() in ("{}", json.dumps({"version": 1}, indent=2))
    if emptied and not existed_before and not path.is_symlink():  # a file only `install` created: leave nothing behind
        if not dry_run:
            path.unlink()
            backup.unlink(missing_ok=True)
            _record_install(path, home)
            for directory in (path.parent, path.parent.parent):   # ``.copilot/hooks`` and ``.copilot``
                _remove_created_dir(directory, home)
        print(f"{'would remove' if dry_run else 'removed'} {path} (it held only IntentShield's hooks)")
        return path
    records._write(path, text, dry_run)
    if not dry_run:
        if not _backup_holds_servers(backup):  # wrap's record of the servers it rewrote is still needed
            backup.unlink(missing_ok=True)
        _record_install(path, home)
    print(f"{'would remove' if dry_run else 'removed'} {harness} hooks from {path}")
    return path


NEXT_STEP = "Start {harness} and send any prompt, then run `intentshield doctor`."
