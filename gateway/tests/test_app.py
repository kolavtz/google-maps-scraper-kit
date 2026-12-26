"""App-level tests: whoami gate, bearer parsing, healthz. FastAPI TestClient."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from gateway import app as app_module
from gateway.app import create_app
from gateway.config import Config
from gateway.jwks import JwksVerifier

OVERRIDES = {
    "SUPABASE_URL": "https://testref.supabase.co",
    "SUPABASE_PUBLISHABLE_KEY": "pub",
    "SUPABASE_JWKS_URL": "https://testref.supabase.co/auth/v1/.well-known/jwks.json",
}


@pytest.fixture()
def client(jwks_client, make_token, monkeypatch):
    verifier = JwksVerifier(OVERRIDES["SUPABASE_URL"], OVERRIDES["SUPABASE_JWKS_URL"], fetcher=jwks_client)
    monkeypatch.setattr(app_module, "_verifier", lambda cfg: verifier)
    app = create_app(Config.load(overrides=OVERRIDES))
    with TestClient(app) as c:
        yield c


def test_healthz_open(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_head_health_checks(client):
    # Render's default port probe sends HEAD /; health checks use /healthz.
    # A 405 makes Render mark the service unhealthy and restart it in a loop.
    assert client.request("HEAD", "/").status_code == 200
    assert client.request("HEAD", "/healthz").status_code == 200


def test_whoami_requires_bearer(client):
    response = client.get("/api/whoami")
    assert response.status_code == 401


def test_whoami_rejects_garbage_token(client):
    response = client.get("/api/whoami", headers={"Authorization": "Bearer not-a-jwt"})
    assert response.status_code == 401


def test_whoami_accepts_valid_token(client, make_token):
    response = client.get("/api/whoami", headers={"Authorization": f"Bearer {make_token()}"})
    assert response.status_code == 200
    assert response.json() == {
        "user_id": "11111111-2222-3333-4444-555555555555",
        "email": "op@example.com",
    }


class FakeEngine:
    """Stands in for the local engine on the /app route (no real engine here)."""

    async def fetch_html(self, path, api_key):
        return "<html><head><title>kit</title></head><body></body></html>"

    async def aclose(self):
        return None


class BrokenEngine(FakeEngine):
    async def fetch_html(self, path, api_key):
        raise httpx.ConnectError("refused")


def test_app_serves_engine_ui_with_bootstrap(client, monkeypatch):
    monkeypatch.setattr(client.app.state, "proxy", FakeEngine())
    response = client.get("/app")
    assert response.status_code == 200
    assert "gmskit-token" in response.text  # the bootstrap script is present
    assert "Sign out" in response.text
    assert response.text.index("gmskit-token") < response.text.index("</head>")


def test_app_returns_502_when_engine_down(client, monkeypatch):
    monkeypatch.setattr(client.app.state, "proxy", BrokenEngine())
    response = client.get("/app")
    assert response.status_code == 502


def test_inject_bootstrap_placement():
    html = "<html><head><title>x</title></head><body></body></html>"
    out = app_module._inject_bootstrap(html)
    assert out.index("</head>") > out.index("<script>") > out.index("<head>")
    # no </head>: fall back to just after <head>
    out2 = app_module._inject_bootstrap("<html><head><title>x</title>")
    assert out2.index("<script>") > out2.index("<head>")
    # no head at all: prepend
    out3 = app_module._inject_bootstrap("plain text")
    assert out3.startswith("<script>")
