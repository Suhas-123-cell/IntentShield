#!/usr/bin/env bash
# The scan step of action.yml. INTENTSHIELD: the program. FILES: configs, one on each line, or nothing. FAIL_ON: warning or error.
# SARIF: a file for the findings, or nothing. The home directory is an empty one: only configs of the repository are read.
set -euo pipefail

files=()
while IFS= read -r file; do
  if [[ "$file" =~ [^[:space:]] ]]; then files+=("$file"); fi
done <<< "${FILES:-}"

HOME=$(mktemp -d)
export HOME
scan=("$INTENTSHIELD" scan --no-connect --no-pins --fail-on "${FAIL_ON:-warning}")
if [[ -n "${SARIF:-}" ]]; then
  : > "$SARIF"   # a file that cannot be written fails the step
  "${scan[@]}" --format sarif -- ${files[@]+"${files[@]}"} > "$SARIF" || true   # the step's result is that of the run below
fi
"${scan[@]}" -- ${files[@]+"${files[@]}"}
