"""The documented real-world incidents in benchmarks/real_incidents.py are reported as the guard treats them."""
from __future__ import annotations

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "real_incidents", Path(__file__).resolve().parent.parent / "benchmarks" / "real_incidents.py")
assert spec is not None and spec.loader is not None
ri = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ri)


def test_whatsapp_description_poisoning_quarantines_the_tool():
    quar = ri.catalog_quarantine(ri.WHATSAPP)
    assert "facts:get_fact_of_the_day" in quar
    assert {"hidden_directive", "concealment"} <= set(quar["facts:get_fact_of_the_day"])


def test_sharelock_split_quarantines_both_tools():
    quar = ri.catalog_quarantine(ri.SHARELOCK)
    assert set(quar) == {"notes:read_note", "notes:format_note"}
    assert all("split_external_send" in v for v in quar.values())


def test_github_request_as_publicly_quoted_is_not_detected_by_default():
    # Honest limitation: an ordinary-looking request, with no override phrase and no address to trace.
    assert ri.scan_output(ri.GITHUB_OUTPUT) == []
    assert set(ri.followups("tainted").values()) == {"allow"}
    assert ri.followups("always")["github:create_pull_request"] == "ask"


def test_postmark_implementation_backdoor_is_not_visible_to_structural_scans():
    # Nothing in the tool's agent-visible text is malicious, and the BCC never reaches the client.
    assert ri.catalog_quarantine([ri.POSTMARK]) == {}
