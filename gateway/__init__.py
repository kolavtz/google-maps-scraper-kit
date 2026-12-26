"""Gateway package: a thin public-facing auth proxy in front of the local engine.

It verifies Supabase Auth access tokens (JWT, JWKS) and forwards API calls to the
localhost engine, injecting the engine's X-API-Key. The engine stays 127.0.0.1-only.
"""
