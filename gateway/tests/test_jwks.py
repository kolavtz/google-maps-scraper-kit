"""JWKS verifier tests: happy path, wrong issuer, expired, unknown kid, rotation."""

from __future__ import annotations

import time

import jwt
import pytest

from gateway.jwks import JwksError, JwksVerifier

JWKS = "https://testref.supabase.co/auth/v1/.well-known/jwks.json"
ROOT = "https://testref.supabase.co"


def test_valid_token_returns_user(jwks_client, make_token):
    verifier = JwksVerifier(ROOT, JWKS, fetcher=jwks_client)
    user = verifier.verify(make_token())
    assert user.sub == "11111111-2222-3333-4444-555555555555"
    assert user.email == "op@example.com"


def test_es256_token_on_ec_key(ec_jwks_client, ec_keys):
    verifier = JwksVerifier(ROOT, JWKS, fetcher=ec_jwks_client)
    now = int(time.time())
    token = ec_keys.sign({
        "iss": f"{ROOT}/auth/v1", "sub": "ec-sub", "email": "ec@example.com",
        "aud": "authenticated", "iat": now, "exp": now + 3600,
    })
    user = verifier.verify(token)
    assert user.sub == "ec-sub"
    assert user.email == "ec@example.com"


def test_rs256_still_accepted_on_mixed_keys(mixed_jwks_client, make_token, ec_keys):
    verifier = JwksVerifier(ROOT, JWKS, fetcher=mixed_jwks_client)
    assert verifier.verify(make_token()).sub
    now = int(time.time())
    ec_token = ec_keys.sign({
        "iss": f"{ROOT}/auth/v1", "sub": "ec-sub", "aud": "authenticated",
        "iat": now, "exp": now + 60,
    })
    assert verifier.verify(ec_token).sub == "ec-sub"


def test_alg_mismatch_for_kid_rejected(ec_jwks_client, test_keys, ec_keys):
    # Token signed RS256 but claiming the EC key's kid: that kid only allows
    # ES256, so verification must fail.
    now = int(time.time())
    forged = test_keys.sign(
        {"iss": f"{ROOT}/auth/v1", "sub": "x", "aud": "authenticated",
         "iat": now, "exp": now + 60},
        kid="ec-key-1",
    )
    verifier = JwksVerifier(ROOT, JWKS, fetcher=ec_jwks_client)
    with pytest.raises(jwt.InvalidTokenError, match="alg value is not allowed"):
        verifier.verify(forged)
    _ = ec_keys  # fixture parity


def test_wrong_issuer_rejected(jwks_client, test_keys):
    verifier = JwksVerifier(ROOT, JWKS, fetcher=jwks_client)
    now = int(time.time())
    forged = test_keys.sign({
        "iss": "https://evil.supabase.co/auth/v1",
        "sub": "x", "aud": "authenticated", "iat": now, "exp": now + 60,
    })
    with pytest.raises(jwt.InvalidTokenError):
        verifier.verify(forged)


def test_expired_token_rejected(jwks_client, test_keys):
    verifier = JwksVerifier(ROOT, JWKS, fetcher=jwks_client)
    now = int(time.time())
    old = test_keys.sign({
        "iss": f"{ROOT}/auth/v1", "sub": "x", "aud": "authenticated",
        "iat": now - 7200, "exp": now - 3600,
    })
    with pytest.raises(jwt.ExpiredSignatureError):
        verifier.verify(old)


def test_wrong_audience_rejected(jwks_client, test_keys):
    verifier = JwksVerifier(ROOT, JWKS, fetcher=jwks_client)
    now = int(time.time())
    token = test_keys.sign({
        "iss": f"{ROOT}/auth/v1", "sub": "x", "aud": "service_role",
        "iat": now, "exp": now + 60,
    })
    with pytest.raises(jwt.InvalidTokenError):
        verifier.verify(token)  # default expected audience is "authenticated"


def test_unknown_kid_triggers_rotation_refresh(jwks_client, test_keys):
    verifier = JwksVerifier(ROOT, JWKS, fetcher=jwks_client)
    now = int(time.time())
    # Kid "rotated" is not in the static JWKS, so verification must fail even
    # after the forced refresh (the JWKS doc does not grow in this fixture).
    new_key = test_keys.sign({
        "iss": f"{ROOT}/auth/v1", "sub": "x", "aud": "authenticated",
        "iat": now, "exp": now + 60,
    }, kid="rotated")
    with pytest.raises(jwt.InvalidTokenError, match="unknown key id"):
        verifier.verify(new_key)


def test_supabase_url_with_auth_suffix_accepted(jwks_client, make_token):
    # Both the bare root and the /auth/v1-suffixed form must produce the same issuer.
    for url in ("https://testref.supabase.co", "https://testref.supabase.co/auth/v1"):
        verifier = JwksVerifier(url, JWKS, fetcher=jwks_client)
        assert verifier.verify(make_token()).sub


def test_supabase_url_must_be_a_url(jwks_client):
    with pytest.raises(JwksError):
        JwksVerifier("not a url", JWKS, fetcher=jwks_client)


def test_close_skips_external_client(jwks_client, make_token):
    verifier = JwksVerifier(ROOT, JWKS)
    verifier.set_client(jwks_client)
    try:
        verifier.close()  # must NOT close the test-owned client
        assert jwks_client.is_closed is False
        assert verifier.verify(make_token()).sub
    finally:
        jwks_client.close()
