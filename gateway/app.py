"""Gateway app factory. S1: configuration + verified-user plumbing; proxy S3."""

from __future__ import annotations

from functools import lru_cache

import jwt as pyjwt
from fastapi import FastAPI, Header, HTTPException

from .config import Config
from .jwks import JwksVerifier, VerifiedUser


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

    @app.get("/api/whoami")
    def whoami(authorization: str | None = Header(default=None)) -> dict:
        user = current_user(authorization)
        return {"user_id": user.sub, "email": user.email}

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing Bearer token")
    return authorization.split(" ", 1)[1].strip()
