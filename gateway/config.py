"""Gateway configuration, loaded from the environment (the kit's .env or a real env).

Only the public/publishable Supabase key and the JWKS URL are ever needed in the
public path; the secret key and Postgres password are for the provisioning CLI
(gateway/manage.py, Sprint 4), so they are optional here.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

REQUIRED = ("SUPABASE_URL", "SUPABASE_PUBLISHABLE_KEY", "SUPABASE_JWKS_URL")
OPTIONAL = ("SUPABASE_SECRET_KEY", "SUPABASE_POSTGRES_PASSWORD")


def _env_map(overrides: dict[str, str] | None = None) -> dict[str, str]:
    """The process environment, with the kit's .env as a fallback layer.

    A real environment variable always wins over the .env file.
    """
    values: dict[str, str] = {}
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if env_file.is_file():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    for key, value in os.environ.items():
        values[key] = value
    if overrides:
        values.update(overrides)
    return values


@dataclass(frozen=True)
class Config:
    supabase_url: str
    publishable_key: str
    jwks_url: str
    secret_key: str | None
    postgres_password: str | None
    engine_base_url: str = "http://127.0.0.1:8080"
    engine_api_key: str | None = None

    def __post_init__(self) -> None:
        # Validation only: `load()` normalizes (rstrip) before constructing.
        if not self.supabase_url:
            raise ValueError("SUPABASE_URL is empty")
        if not self.jwks_url:
            raise ValueError("SUPABASE_JWKS_URL is empty")
        if not self.publishable_key:
            raise ValueError("SUPABASE_PUBLISHABLE_KEY is empty")

    @classmethod
    def load(cls, overrides: dict[str, str] | None = None) -> "Config":
        env = _env_map(overrides)
        missing = [k for k in REQUIRED if not env.get(k)]
        if missing:
            raise KeyError(f"missing required config: {', '.join(missing)}")
        return cls(
            supabase_url=env["SUPABASE_URL"].rstrip("/"),
            publishable_key=env["SUPABASE_PUBLISHABLE_KEY"],
            jwks_url=env["SUPABASE_JWKS_URL"],
            secret_key=env.get("SUPABASE_SECRET_KEY") or None,
            postgres_password=env.get("SUPABASE_POSTGRES_PASSWORD") or None,
            engine_base_url=env.get("GATEWAY_ENGINE_URL")
            or f"http://127.0.0.1:{env.get('SCRAPER_PORT') or '8080'}",
            engine_api_key=env.get("GATEWAY_ENGINE_API_KEY") or None,
        )
