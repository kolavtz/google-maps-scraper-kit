"""Config loader tests: .env fallback layering, required-key errors, engine URL."""

from __future__ import annotations

import pytest

from gateway.config import Config


def test_loads_required_from_process_env(monkeypatch, tmp_path):
    for key in ("SUPABASE_URL", "SUPABASE_PUBLISHABLE_KEY", "SUPABASE_JWKS_URL"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("SUPABASE_URL", "https://ref.supabase.co/")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "pub")
    monkeypatch.setenv("SUPABASE_JWKS_URL", "https://ref.supabase.co/auth/v1/.well-known/jwks.json")
    monkeypatch.delenv("SUPABASE_SECRET_KEY", raising=False)
    monkeypatch.delenv("SUPABASE_POSTGRES_PASSWORD", raising=False)
    # The repo .env carries real secret/postgres keys; override them to blank so
    # the optional fields are deterministically None (overrides merge last).
    blank = {"SUPABASE_SECRET_KEY": "", "SUPABASE_POSTGRES_PASSWORD": ""}
    # Overrides simulate the .env layer (and win over the repo .env); process env
    # still wins over both, so engine URL picks up SCRAPER_PORT from the override.
    cfg = Config.load({
        "SUPABASE_URL": "https://ref.supabase.co/",
        "SUPABASE_PUBLISHABLE_KEY": "pub",
        "SUPABASE_JWKS_URL": "https://ref.supabase.co/auth/v1/.well-known/jwks.json",
        "SCRAPER_PORT": "9091",
        **blank,
    })
    assert cfg.supabase_url == "https://ref.supabase.co"  # trailing slash stripped
    assert cfg.engine_base_url == "http://127.0.0.1:9091"
    assert cfg.secret_key is None


def test_missing_required_raises(monkeypatch):
    for key in ("SUPABASE_URL", "SUPABASE_PUBLISHABLE_KEY", "SUPABASE_JWKS_URL"):
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(KeyError, match="SUPABASE_URL"):
        Config.load(overrides={
            "SUPABASE_URL": "",  # blank counts as missing
            "SUPABASE_PUBLISHABLE_KEY": "pub",
            "SUPABASE_JWKS_URL": "https://ref.supabase.co/auth/v1/.well-known/jwks.json",
        })


def test_engine_url_override_wins(monkeypatch):
    monkeypatch.delenv("GATEWAY_ENGINE_URL", raising=False)
    monkeypatch.setenv("GATEWAY_ENGINE_URL", "http://10.0.0.5:8080")
    monkeypatch.delenv("SCRAPER_PORT", raising=False)
    cfg = Config.load(overrides={
        "SUPABASE_URL": "https://ref.supabase.co",
        "SUPABASE_PUBLISHABLE_KEY": "pub",
        "SUPABASE_JWKS_URL": "https://ref.supabase.co/auth/v1/.well-known/jwks.json",
    })
    assert cfg.engine_base_url == "http://10.0.0.5:8080"
