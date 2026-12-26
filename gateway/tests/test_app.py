"""App-level tests: whoami gate, bearer parsing, healthz. FastAPI TestClient."""

from __future__ import annotations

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
