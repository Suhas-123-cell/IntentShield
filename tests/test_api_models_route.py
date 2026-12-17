"""The model status route of the web API is behind the agent token when one is set, and the API reports the package's version."""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from intentshield import __version__
from intentshield.api import create_app
from intentshield.mcp_server import request_path

LOCAL = "http://127.0.0.1:8000"   # the address the API listens on


def test_the_model_status_needs_the_agent_token_when_one_is_set(tmp_path: Path):
    with TestClient(create_app(tmp_path / "api.db", control_token="ctl", agent_token="agent"), base_url=LOCAL) as client:
        assert client.get("/api/models").status_code == 401
        assert client.get("/api/models", headers={"authorization": "Bearer wrong"}).status_code == 401
        assert client.get("/api/models", headers={"authorization": "Bearer agent"}).status_code == 200
        assert client.get("/api/models", headers={"authorization": "Bearer ctl"}).status_code == 200


def test_the_model_status_stays_open_when_no_token_is_set(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("INTENTSHIELD_AGENT_TOKEN", raising=False)
    monkeypatch.delenv("INTENTSHIELD_CONTROL_TOKEN", raising=False)
    with TestClient(create_app(tmp_path / "api.db"), base_url=LOCAL) as client:
        assert client.get("/api/models").status_code == 200


def test_the_api_reports_the_package_version(tmp_path: Path):
    with TestClient(create_app(tmp_path / "api.db", control_token="ctl", agent_token="agent"), base_url=LOCAL) as client:
        assert client.get("/openapi.json").json()["info"]["version"] == __version__


def test_the_api_answers_only_a_host_header_that_names_this_machine(tmp_path: Path):
    with TestClient(create_app(tmp_path / "api.db"), base_url=LOCAL) as client:
        for host in ("127.0.0.1", "127.0.0.1:8000", "localhost:8000", "localhost.:8000", "localhost.", "[::1]:8000", "[::1]"):
            assert client.get("/api/security/status", headers={"host": host}).status_code == 200, host
        for host in ("testserver", "evil.example", "localhost.evil.example:8000", "127.0.0.1.evil.example", "[::2]:8000",
                     "localhost:abc", "[::1].evil.example", "[::1]x:8000", "localhost:", "127.0.0.1:80:80"):
            refused = client.get("/api/security/status", headers={"host": host})
            assert refused.status_code == 400, host
            assert refused.headers["x-frame-options"] == "DENY"


def test_the_path_is_read_when_the_host_header_cannot_be_parsed():
    """Older Starlette raises ValueError from ``request.url`` for a Host such as ``[::1].evil.example``: the path the server was
    given is used, so the request reaches the Host check and is refused there, not answered with an error."""
    class Unparsed:
        scope = {"path": "/api/approvals/a1"}

        @property
        def url(self):
            raise ValueError("Invalid IPv6 URL")

    class Parsed:
        scope = {"path": "/ignored"}

        class url:
            path = "/api/models"

    assert request_path(Unparsed()) == "/api/approvals/a1"
    assert request_path(Parsed()) == "/api/models"
