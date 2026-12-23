#!/usr/bin/env bash
# The install step of action.yml. ACTION_PATH: the files of the action. PLACE: an empty folder for the program.
# The step runs in a checked-out repository, whose files are not trusted. Python puts the current folder first on its path when it
# is run with -m, and would import a venv.py or pip.py that lies there, so each run has -I and stands in another folder.
# A job can use the action more than once, in two versions as well, so each run starts with a new environment.
# The dependencies are the locked ones, with hashes. The package itself is read from the action's files, so nothing is built.
set -euo pipefail

mkdir -p "$PLACE"
cd "$PLACE"
python3 -I -m venv --clear env
python="$PLACE/env/bin/python"
"$python" -I -m pip install --quiet --disable-pip-version-check --only-binary :all: --require-hashes \
  -r "$ACTION_PATH/.github/scripts/action_requirements.txt"
"$python" -I - "$ACTION_PATH" <<'PYTHON'
# A path file instead of an installed copy, and the metadata that the version is read from.
import pathlib
import sys
import sysconfig
import tomllib

action, packages = pathlib.Path(sys.argv[1]), pathlib.Path(sysconfig.get_path("purelib"))
version = tomllib.loads((action / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
(packages / "intentshield.pth").write_text(f"{action / 'src'}\n", encoding="utf-8")
about = packages / f"intentshield_mcp-{version}.dist-info"
about.mkdir()
(about / "METADATA").write_text(f"Metadata-Version: 2.1\nName: intentshield-mcp\nVersion: {version}\n", encoding="utf-8")
PYTHON
printf '#!/bin/sh\nexec "%s" -I -m intentshield "$@"\n' "$python" > "$PLACE/intentshield"
chmod +x "$PLACE/intentshield"
