"""Shared fixtures: an in-process JWKS server + signed test tokens.

Runs entirely in memory — no network, no Chrome — so CI and `python3 -m pytest
gateway/tests` work offline.
"""

from __future__ import annotations

import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


class TestKeys:
    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = self.key.public_key().public_numbers()
        self.jwk = {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": "test-key-1",
            "n": _b64u(public.n),
            "e": _b64u(public.e),
        }
        self.private_pem = self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def sign(self, claims: dict, kid: str = "test-key-1") -> str:
        return jwt.encode(
            claims,
            self.private_pem,
            algorithm="RS256",
            headers={"kid": kid},
        )


def _b64u(value: int) -> str:
    import base64

    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


@pytest.fixture()
def test_keys() -> TestKeys:
    return TestKeys()


class EcTestKeys:
    """An EC (P-256) keypair — Supabase projects issue ES256 tokens on EC keys."""

    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        numbers = self.key.public_key().public_numbers()
        self.jwk = {
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": "ec-key-1",
            "x": _b64u(numbers.x),
            "y": _b64u(numbers.y),
        }
        self.private_pem = self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def sign(self, claims: dict, kid: str = "ec-key-1") -> str:
        return jwt.encode(
            claims,
            self.private_pem,
            algorithm="ES256",
            headers={"kid": kid},
        )


@pytest.fixture()
def ec_keys() -> EcTestKeys:
    return EcTestKeys()


@pytest.fixture()
def jwks_client(test_keys: TestKeys) -> httpx.Client:
    """An httpx client whose /auth/v1/.well-known/jwks.json answers from memory."""
    return _make_jwks_client([test_keys.jwk])


@pytest.fixture()
def ec_jwks_client(ec_keys: EcTestKeys) -> httpx.Client:
    return _make_jwks_client([ec_keys.jwk])


@pytest.fixture()
def mixed_jwks_client(test_keys: TestKeys, ec_keys: EcTestKeys) -> httpx.Client:
    return _make_jwks_client([test_keys.jwk, ec_keys.jwk])


def _make_jwks_client(keys: list[dict]) -> httpx.Client:
    jwks_doc = {"keys": keys}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/.well-known/jwks.json"):
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                content=json.dumps(jwks_doc).encode(),
            )
        return httpx.Response(404, headers={"content-type": "application/json"}, content=b"{}")

    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture()
def make_token(test_keys: TestKeys):
    supabase_root = "https://testref.supabase.co"
    issuer = f"{supabase_root}/auth/v1"

    def make_token(**overrides) -> str:
        now = int(time.time())
        claims = {
            "iss": issuer,
            "sub": "11111111-2222-3333-4444-555555555555",
            "email": "op@example.com",
            "aud": "authenticated",
            "iat": now,
            "exp": now + 3600,
            "role": "authenticated",
        }
        claims.update(overrides)
        return test_keys.sign(claims)

    return make_token
