---
name: Bug report
about: The guard made a wrong decision, crashed, or failed to install
title: ""
labels: bug
---

**Version and placement**
The output of `intentshield --version`, how you installed it (PyPI, or git: `uv tool install git+https://github.com/Suhas-123-cell/IntentShield`; a git install reports the version of the last release), the Python version, the harness and its version (for example `claude --version`), and which layer: hooks (`intentshield-hook <harness>`), transparent proxy (`intentshield-mcp --transparent`) or gateway.

**What happened**
The decision (ALLOW / REVIEW / BLOCK, or allow / ask / deny) and what you expected. Paste the full reason text. A hook's reason is a sentence; only the gateway also has a reason code.

**Reproduction**
The smallest config, hook event or tool call that shows it. Replace real addresses, keys and personal data with benign markers; never paste credentials.

**`intentshield doctor`**
Its output, if the problem is an install or a hook that did not run (right after `install` it prints a warning and exits 0 until a harness has run a hook; see the guide's Troubleshooting).

**Logs**
Relevant stderr or JSON log lines (decision lines carry run, tool, decision and reason codes, never arguments).
