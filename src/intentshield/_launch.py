"""Entry points that print one line, not a traceback, when a package this command needs is not installed.

``pip install --no-deps intentshield-mcp`` leaves only the standard library: the hooks, ``install``, ``uninstall``, ``doctor``
and ``scan --no-connect`` run on it. The other commands (the proxy, ``wrap``, the dashboard, ``scan`` with a connection, the
verifier) need the packages the normal install brings."""
from __future__ import annotations

import contextlib
import errno
import importlib
import os
import sys
from collections.abc import Callable, Generator
from typing import Any, TextIO, cast

# The packages intentshield-mcp depends on (import name -> name on PyPI). Only these are explained: any other missing module is a
# different problem and keeps its traceback.
_DEPENDENCIES = {"fastapi": "fastapi", "uvicorn": "uvicorn", "mcp": "mcp", "pydantic": "pydantic", "jsonschema": "jsonschema",
                 "dotenv": "python-dotenv", "anyio": "anyio", "starlette": "starlette", "httpx2": "httpx2"}


def missing_package(exc: BaseException) -> str | None:
    """The PyPI name of the dependency that ``exc`` (a ModuleNotFoundError) says is missing, else None."""
    if not isinstance(exc, ModuleNotFoundError):
        return None
    return _DEPENDENCIES.get((exc.name or "").partition(".")[0])


def explain(package: str) -> str:
    return (f"intentshield: this command needs the package '{package}', which is not installed (a --no-deps install has only the "
            "hooks, install, uninstall, doctor, demo, wrap-hook and scan --no-connect). "
            "Install everything with: pip install intentshield-mcp")


def guarded(run: Callable[[], Any]) -> Any:
    """``run()``, or a one-line message on stderr and exit status 2 when it needs a package that is not installed."""
    try:
        return run()
    except ModuleNotFoundError as exc:
        package = missing_package(exc)
        if package is None:
            raise
        print(explain(package), file=sys.stderr)
        raise SystemExit(2) from None


def _reader_gone(exc: OSError) -> bool:
    """A write to a pipe that nobody reads any more. Windows calls it an invalid argument."""
    return isinstance(exc, BrokenPipeError) or os.name == "nt" and exc.errno == errno.EINVAL


class _KeepsGoingOnClosedPipe:
    """stdout of a command whose reader has gone (``intentshield install claude | head -1``). The first write that fails puts
    /dev/null in place of the pipe, so that the command finishes what it was doing (an install is not cut off half way) and
    Python has no flush to complain about at exit. Everything else is the real stream."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream

    def _discard(self) -> None:
        with contextlib.suppress(OSError, ValueError):  # no file descriptor (a test's capture): nothing to redirect
            os.dup2(os.open(os.devnull, os.O_WRONLY), self._stream.fileno())

    def write(self, text: str) -> int:
        try:
            return self._stream.write(text)
        except OSError as exc:
            if not _reader_gone(exc):
                raise
            self._discard()
            return len(text)

    def flush(self) -> None:
        try:
            self._stream.flush()
        except OSError as exc:
            if not _reader_gone(exc):
                raise
            self._discard()
            with contextlib.suppress(OSError, ValueError):
                self._stream.flush()  # what was buffered goes to /dev/null now

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


@contextlib.contextmanager
def closed_pipe_ok() -> Generator[None, None, None]:
    """Run the body with a stdout that survives a closed pipe quietly (see ``_KeepsGoingOnClosedPipe``)."""
    stdout = sys.stdout
    if stdout is None:  # pythonw has none
        yield
        return
    wrapper = _KeepsGoingOnClosedPipe(stdout)
    sys.stdout = cast(TextIO, wrapper)
    try:
        yield
    finally:
        wrapper.flush()
        sys.stdout = stdout


def _entry(module: str, program: str, function: str = "main") -> Callable[[], Any]:
    def run() -> Any:
        if sys.argv[1:] == ["--version"]:  # answered before the command's own packages are imported
            from . import __version__

            print(f"{program} {__version__}")
            return None
        return guarded(lambda: getattr(importlib.import_module(f"intentshield.{module}"), function)())

    run.__name__ = f"{module}_{function}"
    return run


mcp = _entry("mcp_server", "intentshield-mcp")
demo_mcp = _entry("demo_mcp_server", "intentshield-demo-mcp")
mcp_verify = _entry("mcp_verify", "intentshield-mcp-verify")
evaluation = _entry("evaluation", "intentshield-eval")
threats = _entry("threat_memory", "intentshield-threats")
