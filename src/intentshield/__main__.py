"""The ``intentshield`` command.

    intentshield serve [--port N]      # the local dashboard and API of the gateway, on 127.0.0.1:8000
    intentshield install <harness>     # register the hooks in Claude Code, Codex CLI, Copilot CLI, Cursor, Gemini CLI or OpenCode
    intentshield uninstall <harness>
    intentshield wrap <mcp json>       # put the transparent proxy in front of the servers a client launches
    intentshield unwrap <mcp json>
    intentshield scan [config ...]     # find the MCP servers your agents use and check their tools (no API key)
    intentshield doctor                # check the hooks and proxies are installed and wired correctly
    intentshield log                   # what the hooks asked about or refused, and why
    intentshield allow                 # let a command or a file the rules ask about pass without the ask
    intentshield rule                  # your own rules: ask about or refuse a command, an MCP tool or a file
    intentshield check COMMAND         # what the shell rules say about a command (read, never run)
    intentshield demo                  # see the hook allow, ask and deny sample calls (runs nothing)
    intentshield wrap-hook --harness H -- <guard command>   # run any hook under the fail-closed launcher and translation

The guard itself is ``intentshield-hook`` (hooks) and ``intentshield-mcp`` (gateway and transparent
proxy); this command installs and runs them. Other commands it installs:

    intentshield-mcp-verify --demo     # check a guarded MCP server through the proxy; no tool is run (--config FILE for yours)
    intentshield-threats list          # show, export or import the attack memory that the hooks and proxies share
    intentshield-hook <harness>        # the hook itself: a harness runs it, `install` writes the entry that does
    intentshield-demo-mcp              # the demo MCP server that `intentshield-mcp-verify --demo` and the demo configs run
    intentshield-eval                  # the offline evaluation on synthetic cases (--out FILE writes the JSON report)
"""
from __future__ import annotations

import argparse
import contextlib
import os
import sys
from typing import Any

from . import __version__, _launch, check, doctor, install, scan
from .harness import allowlist, decisions, ownrules


def _port_problem(port: int) -> str:
    """Why the dashboard cannot listen on 127.0.0.1:``port``, in one line with what to do, or "" when it can."""
    import errno
    import socket

    if not 1 <= port <= 65535:  # 0 would bind, to a port the OS picks, and the banner would name port 0
        return f"port {port} is not a port number (use 1 to 65535)"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            if os.name != "nt":  # as the server sets it: a port in TIME_WAIT is free, one that is listening is not
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", port))
    except (OSError, OverflowError) as exc:
        other = port + 1 if 1023 < port < 65535 else 8001  # below 1024 the next port needs the same rights
        if isinstance(exc, OverflowError):
            return f"port {port} is not a port number (use 1 to 65535)"
        if exc.errno == errno.EADDRINUSE:
            return f"port {port} is in use; try `intentshield serve --port {other}`"
        if exc.errno == errno.EACCES:
            return f"port {port} needs more rights than you have; try `intentshield serve --port {other}`"
        return f"cannot listen on port {port} ({exc.strerror or exc}); try `intentshield serve --port {other}`"
    return ""


def serve(port: int = 8000) -> None:
    import uvicorn

    from .logs import configure_logging

    if problem := _port_problem(port):
        print(f"intentshield serve: {problem}", file=sys.stderr)
        raise SystemExit(1)
    configure_logging()

    def app() -> Any:
        """The app factory uvicorn calls. The app is built first, and it refuses to start (an agent token with no control
        token, a proxy config that does not load) before the dashboard line is printed: the line promises a server."""
        from .api import create_app

        built = create_app()
        print(f"IntentShield dashboard on http://127.0.0.1:{port}, Ctrl-C to stop; `intentshield --help` for commands",
              flush=True)
        return built

    # No proxy headers: every local client would be a trusted proxy and could pick its own
    # address in X-Forwarded-For, dodging the rate limit.
    try:
        uvicorn.run(app, factory=True, host="127.0.0.1", port=port, reload=False, proxy_headers=False)
    except ValueError as exc:   # a setting the server refuses to start with (an agent token with no control token)
        print(f"intentshield serve: {exc}", file=sys.stderr)
        raise SystemExit(1) from None


def main(argv: list[str] | None = None) -> None:
    # The hook shim is on the path of every tool call and writes its one reply itself: it runs as it always did.
    given = sys.argv[1:] if argv is None else argv
    quiet = contextlib.nullcontext() if given[:1] == ["wrap-hook"] else _launch.closed_pipe_ok()
    try:
        with quiet:
            _launch.guarded(lambda: _main(argv))
    except KeyboardInterrupt:  # Ctrl-C during a scan or a connection check is not an error to show a traceback for
        print("intentshield: interrupted", file=sys.stderr)
        raise SystemExit(130) from None


def _main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["wrap-hook"]:  # the harness waits for it: its own parser, none of the others' imports
        from . import wrap_hook

        wrap_hook.main(argv[1:])
        return
    parser = argparse.ArgumentParser(prog="intentshield", description=__doc__.strip().replace("``", ""),
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"intentshield {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="run the local dashboard and API of the gateway").add_argument(
        "--port", type=int, default=8000, help="TCP port on 127.0.0.1 (default 8000)")
    install.add_subcommands(sub)
    scan.add_subcommand(sub)
    doctor.add_subcommand(sub)
    doctor.add_demo_subcommand(sub)
    decisions.add_subcommand(sub)
    allowlist.add_subcommand(sub)
    ownrules.add_subcommand(sub)
    check.add_subcommand(sub)
    sub.add_parser("wrap-hook", help="run any third-party hook under the fail-closed launcher and verdict translation "
                                     "(see intentshield wrap-hook --help)", add_help=False)
    for name, subparser in sub.choices.items():  # `intentshield doctor --version` answers, instead of a usage error
        if name != "wrap-hook":
            subparser.add_argument("--version", action="version", version=f"intentshield {__version__}", help=argparse.SUPPRESS)
    if not argv:
        parser.print_help()
        return
    args, extra = parser.parse_known_args(argv)
    if extra:  # name the subcommand and print its usage, not the top-level one
        (sub.choices[args.command] if args.command in sub.choices else parser).error(f"unrecognized arguments: {' '.join(extra)}")
    if args.command == "serve":
        serve(args.port)
        return
    if args.command == "demo":
        sys.exit(doctor.demo())
    runner = {"scan": scan.run, "doctor": doctor.run, "log": decisions.run, "allow": allowlist.run, "rule": ownrules.run,
              "check": check.run}.get(args.command, install.run)
    sys.exit(runner(args))


if __name__ == "__main__":
    main()
