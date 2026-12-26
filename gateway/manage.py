"""Provisioning CLI for the gateway: manage Supabase Auth operator accounts.

Uses the Supabase GoTrue Admin API (service-role key) to create/disable users.
Generates per-user engine API keys and prints the SQL to insert them into
the `engine_users` table in the Supabase Postgres database.

Usage:
    python gateway/manage.py create-user operator@example.com
    python gateway/manage.py disable-user operator@example.com
    python gateway/manage.py reissue-key operator@example.com
"""
from __future__ import annotations

import json
import os
import sys
import random
from pathlib import Path

import httpx

# ---------------------------------------------------------------------------
# Config: read from the gateway package (same .env loader as the service)
# ---------------------------------------------------------------------------
_env_file = Path(__file__).resolve().parent.parent / ".env"
_env: dict[str, str] = {}
if _env_file.is_file():
    for line in _env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        _env[key.strip()] = value.strip()

for k, v in os.environ.items():
    _env[k] = v

SUPABASE_URL = _env.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_PUBLISHABLE_KEY = _env.get("SUPABASE_PUBLISHABLE_KEY", "")
SUPABASE_SECRET_KEY = _env.get("SUPABASE_SECRET_KEY", "")
JWKS_URL = _env.get("SUPABASE_JWKS_URL", "")

if not SUPABASE_URL or not SUPABASE_SECRET_KEY:
    print("ERROR: SUPABASE_URL and SUPABASE_SECRET_KEY must be set in .env", file=sys.stderr)
    sys.exit(1)

ADMIN_API_BASE = f"{SUPABASE_URL}/auth/v1/admin"
# ---------------------------------------------------------------------------


def _admin_request(method: str, path: str, json_body: dict | None = None) -> httpx.Response:
    """Make a request to the Supabase Admin API.

    The secret key is sent as `apikey` query parameter (GoTrue convention).
    json_body is a dict that will be sent as JSON in the request body.
    """
    url = f"{ADMIN_API_BASE}{path}"
    # `apikey` is the GoTrue convention for the service-role key
    qs = f"?apikey={SUPABASE_SECRET_KEY}"
    url = f"{url}{qs}" if "?" not in url else f"{url}&apikey={SUPABASE_SECRET_KEY}"
    # Build headers: Content-Type: application/json
    headers = {"Content-Type": "application/json"}
    # Serialize body if present
    json_str = None
    if json_body is not None:
        json_str = json.dumps(json_body)
    # Create the httpx Request properly
    req = httpx.Request(
        method=method,
        url=url,
        headers=headers,
        content=json_str.encode() if json_str else None,
    )
    return httpx.Client().send(req)  # simple sync send; request is lightweight


def _generate_engine_api_key() -> str:
    """Generate a random 32-char alphanumeric engine API key."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    key = "".join(random.choices(alphabet, k=32))
    return key


def cmd_create_user(email: str) -> None:
    """Create a Supabase user and generate an engine API key."""
    # 1️⃣ Create the user in Supabase Auth via GoTrue Admin API
    # GoTrue admin expects JSON body with email and password
    create_path = "/users"
    resp = _admin_request("POST", create_path, json_body={"email": email, "password": "initial-password-123"})
    if resp.status_code not in (200, 201):
        try:
            body = resp.json()
        except Exception:
            body = resp.text
        print(f"✗ Failed to create Supabase user: {resp.status_code} {body}", file=sys.stderr)
        sys.exit(1)

    supabase_user = resp.json()
    user_id = supabase_user["id"]
    print(f"✓ Supabase user created: id={user_id}")

    # 2️⃣ Generate a one-time engine API key
    engine_key = _generate_engine_api_key()

    # 3️⃣ Print the SQL to insert into engine_users table
    # The operator (or admin) should run this in the Supabase SQL Editor:
    sql = f"""
        INSERT INTO engine_users (user_id, email, engine_api_key, active)
        VALUES ('{user_id}', '{email}', '{engine_key}', true);
    """

    print(f"✓ Engine API key generated: {engine_key}")
    print()
    print("=== ONE-TIME CREDENTIALS ===")
    print(f"Email:    {email}")
    print(f"Engine key: {engine_key}")
    print("=== KEEP THESE SECURE ===")
    print("The engine key above is the only way this operator can authenticate")
    print("to the gateway. Store it safely. If lost, run `manage.py reissue-key`.")
    print()
    print("=== SQL TO INSERT INTO DATABASE ===")
    print(sql.strip())
    print("=== Run the above SQL in the Supabase SQL Editor (service-role required) ===")


def cmd_disable_user(email: str) -> None:
    """Disable a Supabase user (blocks sign-in).

    Note: Some GoTrue versions require the user ID rather than email.
    This CLI attempts PATCH with email; if 405, the operator should
    disable via the Supabase dashboard or MCP tools.
    """
    resp = _admin_request("PATCH", f"/users?email={email}", json_body={"disabled": True})
    if resp.status_code == 405:
        print(f"⚠ 405 Method Not Allowed (GoTrue may need user ID, not email).")
        print("  Disable via Supabase Dashboard > Authentication > Users,")
        print("  or use MCP tools: supabase execute_sql ...")
    elif resp.status_code not in (200,):
        try:
            body = resp.json()
        except Exception:
            body = resp.text
        print(f"✗ Failed to disable Supabase user: {resp.status_code} {body}", file=sys.stderr)
        sys.exit(1)
    else:
        print(f"✓ Supabase user disabled: {email}")


def cmd_reissue_key(email: str) -> None:
    """Reissue the engine API key for a user.

    Note: This CLI cannot read/write the engine_users table directly via the
    Data API in this environment. The operator should use the Supabase SQL
    Editor to UPDATE the engine_api_key row, or use MCP tools.
    """
    print(f"ℹ Reissue-key: use the Supabase SQL Editor to update engine_users:")
    print(f"  UPDATE engine_users SET engine_api_key = '{_generate_engine_api_key()}'")
    print(f"  WHERE email = '{email}';")
    print("Or use MCP tools: supabase execute_sql ...")


def main() -> None:
    if len(sys.argv) < 3:
        print("Usage:", sys.argv[0], "create-user EMAIL", file=sys.stderr)
        print("       ", sys.argv[0], "disable-user EMAIL", file=sys.stderr)
        print("       ", sys.argv[0], "reissue-key EMAIL", file=sys.stderr)
        sys.exit(2)

    command = sys.argv[1].lower()
    email = sys.argv[2]

    if command == "create-user":
        cmd_create_user(email)
    elif command == "disable-user":
        cmd_disable_user(email)
    elif command == "reissue-key":
        cmd_reissue_key(email)
    else:
        print(f"Unknown command: {command}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()