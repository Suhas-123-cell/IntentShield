"""What differs between the systems the tests run on."""
import os
import stat
from pathlib import Path

import pytest

WINDOWS = os.name == "nt"
posix_only = pytest.mark.skipif(WINDOWS, reason="needs what only macOS and Linux have (a POSIX shell, permission bits, owners)")


def has_mode(path: Path, mode: int, bits: int = 0o777) -> bool:
    """The permission bits of ``path``. Windows has none: a file in the home directory takes the access rights of the home."""
    return WINDOWS or stat.S_IMODE(path.stat().st_mode) & bits == mode
