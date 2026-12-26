"""Engine proxy tests: forwarding, header stripping, API key injection, errors.

The engine is an in-process httpx mock; no real engine or network is needed.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from gateway import app as app_module
from gateway.app import create_app
from gateway.config import Config
from gateway.jwks import JwksVerifier
from gateway.proxy import EngineProxy

OVERRIDES = {
    "SUPABASE_URL": "https://testref.supabase.co",
    "SUPABASE_PUBLISHABLE_KEY": "pub",
    "SUPABASE_JWKS_URL": "https://testref.supabase.co/auth/v1/.well-known/jwks.json",
    "SUPABASE_SECRET_KEY": "",
    "SUPABASE_POSTGRES_PASSWORD": "",
    "GATEWAY_ENGINE_URL": "http://127.0.0.1:8080",
}

_JOB_ID = "11111111-2222-3333-4444-555555555555"


@pytest.fixture()
def env(jwks_client, make_token, monkeypatch):
    """App wired to an in-memory JWKS verifier; returns (client, mock-engine state)."""
    verifier = JwksVerifier(OVERRIDES["SUPABASE_URL"], OVERRIDES["SUPABASE_JWKS_URL"], fetcher=jwks_client)
    monkeypatch.setattr(app_module, "_verifier", lambda cfg: verifier)

    engine_calls: list[httpx.Request] = []
    engine_fail = {"on": False}

    def engine_handler(request: httpx.Request) -> httpx.Response:
        if engine_fail["on"]:
            raise httpx.ConnectError("engine down")
        engine_calls.append(request)
        if request.url.path == "/api/v1/jobs":
            body = [
                {"ID": _JOB_ID, "Status": "ok", "Error": None}
            ]
            if request.method == "POST":
                created = json.loads(request.content)["name"]
                return httpx.Response(200, headers={"content-type": "application/json"},
                                      content=json.dumps({"id": _JOB_ID, "name": created}).encode())
            return httpx.Response(200, headers={"content-type": "application/json"},
                                  content=json.dumps(body).encode())
        if request.url.path.endswith("/download"):
            return httpx.Response(
                200,
                headers={"content-type": "text/csv", "content-disposition": 'attachment; filename="leads.csv"'},
                content=b"name,phone\nAcme,555\n",
            )
        return httpx.Response(404, headers={"content-type": "application/json"}, content=b"{}")

    app = create_app(Config.load(overrides=OVERRIDES))
    app.state.proxy = EngineProxy(httpx.AsyncClient(transport=httpx.MockTransport(engine_handler)))
    client = TestClient(app)
    return client, engine_calls, engine_fail


def test_healthz_open(env):
    assert env[0].get("/healthz").json() == {"status": "ok"}


def test_proxy_requires_valid_token(env):
    client, calls, _ = env
    response = client.get("/api/v1/jobs")
    assert response.status_code == 401
    assert calls == []  # the engine must not be touched without auth
    # Garbage bearer also 401s.
    assert client.get("/api/v1/jobs", headers={"Authorization": "Bearer junk"}).status_code == 401
    assert calls == []


def test_get_jobs_forwards_headers_stripped(env, make_token):
    client, calls, _ = env
    response = client.get("/api/v1/jobs", headers={"Authorization": f"Bearer {make_token()}"})
    assert response.status_code == 200
    assert response.json() == [{"ID": _JOB_ID, "Status": "ok", "Error": None}]
    assert len(calls) == 1
    assert calls[0].method == "GET"
    # No browser-identity headers leak through to the engine.
    forwarded = {k.lower() for k in calls[0].headers}
    for header in ("origin", "cookie", "authorization", "x-api-key"):
        assert header not in forwarded


def test_api_key_injected_when_configured(jwks_client, make_token, monkeypatch):
    verifier = JwksVerifier(OVERRIDES["SUPABASE_URL"], OVERRIDES["SUPABASE_JWKS_URL"], fetcher=jwks_client)
    monkeypatch.setattr(app_module, "_verifier", lambda cfg: verifier)
    calls: list[httpx.Request] = []

    def engine_handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, headers={"content-type": "application/json"}, content=b"null")

    cfg = Config.load({**OVERRIDES, "GATEWAY_ENGINE_API_KEY": "engine-secret"})
    app = create_app(cfg)
    app.state.proxy = EngineProxy(httpx.AsyncClient(transport=httpx.MockTransport(engine_handler)))
    with TestClient(app) as client:
        response = client.get("/api/v1/jobs", headers={"Authorization": f"Bearer {make_token()}"})
    assert response.status_code == 200
    assert calls[0].headers.get("x-api-key") == "engine-secret"


def test_download_preserves_content_disposition(env, make_token):
    client, _, _ = env
    token = make_token()
    response = client.get(f"/api/v1/jobs/{_JOB_ID}/download", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.headers.get("content-disposition") == 'attachment; filename="leads.csv"'
    assert response.content == b"name,phone\nAcme,555\n"


def test_engine_down_yields_502(env, make_token):
    client, _, fail = env
    fail["on"] = True
    response = client.get("/api/v1/jobs", headers={"Authorization": f"Bearer {make_token()}"})
    assert response.status_code == 502
    assert "engine unreachable" in response.json()["error"]


def test_unknown_api_route_is_404_not_engine(env, make_token):
    client, calls, _ = env
    response = client.get("/api/v1/nope", headers={"Authorization": f"Bearer {make_token()}"})
    assert response.status_code == 404
    assert calls == []  # never forwarded to the engine
