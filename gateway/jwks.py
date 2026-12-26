"""Supabase Auth token verification: fetch the JWKS once, verify access tokens.

Supabase (GoTrue) signs access tokens with an asymmetric key served from the
project's JWKS endpoint — RS256 on RSA keys, ES256 on EC keys depending on the
project's key type. The allowed `alg` is derived from the key itself (below);
we never see the private key.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx
import jwt

_TOKEN_TTL_SECONDS = 30 * 60  # refresh keys at most every 30 minutes
_MIN_REFRESH_SECONDS = 60


@dataclass
class VerifiedUser:
    """Claims we trust after verification, enough for routing and UI."""

    sub: str  # Supabase user id
    email: str | None
    aud: list[str]
    exp: int


class JwksError(RuntimeError):
    pass


class JwksVerifier:
    """Verify Supabase access tokens against the project's JWKS.

    `fetcher` injects an httpx.Client (tests use a fixture that serves JWKS in
    process) so no network is needed in unit tests.
    """

    def __init__(self, supabase_url: str, jwks_url: str, fetcher: httpx.Client | None = None):
        parsed = urlparse(supabase_url)
        if not parsed.netloc:
            raise JwksError(f"SUPABASE_URL is not a URL: {supabase_url!r}")
        # Accept both "https://ref.supabase.co" and "https://ref.supabase.co/auth/v1";
        # the issuer is always exactly <scheme>://<netloc>/auth/v1.
        self._issuer = f"{parsed.scheme}://{parsed.netloc}/auth/v1"
        self._jwks_url = jwks_url.rstrip("/")
        self._client = fetcher or httpx.Client(timeout=10)
        self._keys: dict[str, jwt.PyJWK] = {}
        self._key_types: dict[str, str] = {}
        self._fetched_at = 0.0
        self._lock = threading.Lock()

    def _ensure_keys(self, force_refresh: bool = False) -> None:
        with self._lock:
            age = time.monotonic() - self._fetched_at
            if not force_refresh or age < _MIN_REFRESH_SECONDS:
                if self._keys:
                    return
            response = self._client.get(self._jwks_url, headers={"Accept": "application/json"})
            response.raise_for_status()
            doc = response.json()
            self._keys = {
                key["kid"]: jwt.PyJWK(key) for key in doc.get("keys", [])
            }
            self._key_types = {
                key["kid"]: key.get("kty", "") for key in doc.get("keys", [])
            }
            self._fetched_at = time.monotonic()

    @staticmethod
    def _algorithms(jwk: jwt.PyJWK, kty: str) -> list[str]:
        """Allowed algs for a JWKS key, derived from its type.

        Supabase issues RS256 on RSA keys and ES256 on EC (P-256) keys; the
        algorithm must match the key or PyJWT rejects it ("specified alg value
        is not allowed"), so we never hardcode a single alg.
        """
        if kty == "EC":
            curve = jwk.key.curve.name
            return {
                "secp256r1": ["ES256"],
                "secp384r1": ["ES384"],
                "secp521r1": ["ES512"],
            }.get(curve, [])
        if kty == "OKP":
            return ["EdDSA"]
        return ["RS256"]

    def verify(self, token: str, expected_aud: str = "authenticated") -> VerifiedUser:
        """Verify signature, issuer, expiry, and audience.

        Retries once with a forced JWKS refresh when the kid is unknown (key
        rotation). Raises jwt.InvalidTokenError subclasses on any failure.
        """
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError:
            raise
        kid = header.get("kid")
        self._ensure_keys()
        if kid not in self._keys:
            self._ensure_keys(force_refresh=True)
        if kid not in self._keys:
            raise jwt.InvalidTokenError(f"unknown key id {kid!r}")
        jwk = self._keys[kid]
        algs = self._algorithms(jwk, self._key_types.get(kid, ""))
        if not algs:
            raise jwt.InvalidTokenError(f"unsupported key for kid {kid!r}")
        claims = jwt.decode(
            token,
            jwk.key,
            algorithms=algs,
            audience=expected_aud,
            issuer=self._issuer,
            options={"require": ["exp", "iat"]},
        )
        return VerifiedUser(
            sub=claims["sub"],
            email=claims.get("email"),
            aud=claims.get("aud", [expected_aud]),
            exp=int(claims["exp"]),
        )

    def close(self) -> None:
        if self._client is not None and not hasattr(self, "_external_client"):
            self._client.close()

    def set_client(self, client: httpx.Client) -> None:
        """Used by tests: mark an externally owned client so close() skips it."""
        self._client = client
        self._external_client = client
