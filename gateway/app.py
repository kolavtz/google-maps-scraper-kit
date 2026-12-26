"""Gateway app factory: Supabase auth + operator pages + engine proxy.

Public routes: / (sign-in), /forgot-password, /healthz, /api/whoami and the
engine's /api/v1/* behind a verified Supabase access token, with the engine's
X-API-Key injected server-side (the engine itself stays 127.0.0.1-only).
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import httpx
import jwt as pyjwt
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from starlette.responses import Response

from .config import Config
from .jwks import JwksVerifier, VerifiedUser
from .proxy import EngineProxy

_STATIC = Path(__file__).resolve().parent / "static"

# The engine's exact API surface (engine/serve.py: do_GET/do_POST/do_DELETE).
# FastAPI {job_id} placeholders — the engine re-validates the UUID itself, so a
# malformed id forwards and comes back as the engine's own 404.
API_ROUTES = {
    "GET": [
        "/api/v1/jobs",
        "/api/v1/cities",
        "/api/v1/jobs/{job_id}",
        "/api/v1/jobs/{job_id}/download",
    ],
    "POST": ["/api/v1/jobs"],
    "DELETE": ["/api/v1/jobs/{job_id}"],
}


def _page(name: str, cfg: Config) -> str:
    """Return a sign-in page with the public Supabase values substituted in.

    Only the publishable key is embedded; it is public by design (Supabase API
    docs), never the secret key.
    """
    html = _STATIC.joinpath(name).read_text(encoding="utf-8")
    return (
        html.replace("__SUPABASE_URL__", cfg.supabase_url)
        .replace("__PUBLISHABLE_KEY__", cfg.publishable_key)
    )


@lru_cache
def _verifier(cfg: Config) -> JwksVerifier:
    return JwksVerifier(cfg.supabase_url, cfg.jwks_url)


def create_app(config: Config | None = None) -> FastAPI:
    cfg = config or Config.load()
    app = FastAPI(title="gmaps-scraper-kit gateway")
    app.state.config = cfg

    def current_user(authorization: str | None = Header(default=None)) -> VerifiedUser:
        token = _bearer(authorization)
        try:
            return _verifier(cfg).verify(token)
        except pyjwt.InvalidTokenError as exc:
            raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
        except Exception as exc:  # JWKS fetch failed, misconfig
            raise HTTPException(status_code=502, detail=f"auth backend unreachable: {exc}") from exc

    @app.get("/", response_class=HTMLResponse)
    def login_page() -> str:
        return _page("index.html", cfg)

    @app.get("/forgot-password", response_class=HTMLResponse)
    def forgot_password_page() -> str:
        return _page("forgot-password.html", cfg)

    @app.get("/api/whoami")
    def whoami(authorization: str | None = Header(default=None)) -> dict:
        user = current_user(authorization)
        return {"user_id": user.sub, "email": user.email}

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    # ------------------------------------------------------------------ engine
    proxy = EngineProxy(httpx.AsyncClient(base_url=cfg.engine_base_url, timeout=300))
    app.state.proxy = proxy

    @app.on_event("shutdown")
    async def _close_proxy() -> None:  # pragma: no cover - lifecycle only
        await proxy.aclose()

    # The patterns above mirror the engine's exact API surface, so a request
    # that matches is already a valid engine path; forward it verbatim. The
    # proxy is read from app.state per request so tests can swap in a mock.
    async def engine_handler(request: Request) -> Response:
        current_user(request.headers.get("authorization"))  # raises 401 JSON
        target = f"{cfg.engine_base_url.rstrip('/')}{request.url.path}"
        return await request.app.state.proxy.forward(request, target, cfg.engine_api_key)

    for method, patterns in API_ROUTES.items():
        for pattern in patterns:
            app.add_api_route(pattern, engine_handler, methods=[method])

    return app


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing Bearer token")
    return authorization.split(" ", 1)[1].strip()
