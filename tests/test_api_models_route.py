"""The model status route of the web API is behind the agent token when one is set, and the API reports the package's version."""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from intentshield import __version__
from intentshield.api import create_app


def test_the_model_status_needs_the_agent_token_when_one_is_set(tmp_path: Path):
    with TestClient(create_app(tmp_path / "api.db", control_token="ctl", agent_token="agent")) as client:
        assert client.get("/api/models").status_code == 401
        assert client.get("/api/models", headers={"authorization": "Bearer wrong"}).status_code == 401
        assert client.get("/api/models", headers={"authorization": "Bearer agent"}).status_code == 200
        assert client.get("/api/models", headers={"authorization": "Bearer ctl"}).status_code == 200


def test_the_model_status_stays_open_when_no_token_is_set(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("INTENTSHIELD_AGENT_TOKEN", raising=False)
    monkeypatch.delenv("INTENTSHIELD_CONTROL_TOKEN", raising=False)
    with TestClient(create_app(tmp_path / "api.db")) as client:
        assert client.get("/api/models").status_code == 200


def test_the_api_reports_the_package_version(tmp_path: Path):
    with TestClient(create_app(tmp_path / "api.db", control_token="ctl", agent_token="agent")) as client:
        assert client.get("/openapi.json").json()["info"]["version"] == __version__
