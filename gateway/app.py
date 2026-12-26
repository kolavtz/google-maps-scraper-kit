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

    # Render's default health check is a HEAD request (HEAD / on the public
    # port); a 405 makes Render restart the container in a loop, so the
    # routes below accept HEAD as well as GET.
    @app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
    def login_page() -> str:
        return _page("index.html", cfg)

    @app.get("/app", response_class=HTMLResponse)
    async def app_page(request: Request) -> str:
        """The engine's own web UI, served through the gateway.

        The page itself needs no Bearer token: after sign-in the operator's
        token is kept in sessionStorage, and the injected bootstrap script
        (below) attaches it to every /api/* call the page makes. An
        unauthenticated visitor gets a 401 from the API and is bounced back
        to / — so the operator UI is reachable only by a signed-in operator.
        """
        try:
            html = await request.app.state.proxy.fetch_html("/", cfg.engine_api_key)
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=502, detail=f"engine unreachable: {type(exc).__name__}"
            ) from exc
        return _inject_bootstrap(html)

    @app.get("/forgot-password", response_class=HTMLResponse)
    def forgot_password_page() -> str:
        return _page("forgot-password.html", cfg)

    @app.get("/api/whoami")
    def whoami(authorization: str | None = Header(default=None)) -> dict:
        user = current_user(authorization)
        return {"user_id": user.sub, "email": user.email}

    @app.api_route("/healthz", methods=["GET", "HEAD"])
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


def _inject_bootstrap(html: str) -> str:
    """Place the bootstrap script just inside <head> so it is declared before
    the page's own scripts execute; fall back to before </head> or at the top."""
    marker = "</head>"
    idx = html.rfind(marker)
    if idx != -1:
        return html[:idx] + _APP_BOOTSTRAP + html[idx:]
    idx = html.rfind("<head>")
    if idx != -1:
        return html[: idx + 6] + _APP_BOOTSTRAP + html[idx + 6:]
    return _APP_BOOTSTRAP + html


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing Bearer token")
    return authorization.split(" ", 1)[1].strip()


# Injected at the top of the engine UI when it is served through the gateway
# (/app). Wraps fetch so every /api/* call the engine page makes carries the
# Supabase Bearer token; a 401 (expired/revoked token) bounces back to sign-in.
# The engine page's own Content-Security-Policy (nonce-only script-src) is not
# forwarded by the proxy, so this un-nonce script runs.
_APP_BOOTSTRAP = """<script>
(function () {
  var t = '';
  try { t = sessionStorage.getItem('gmskit-token') || ''; } catch (e) {}
  var orig = window.fetch;
  window.fetch = function (input, init) {
    var url = typeof input === 'string' ? input : ((input && input.url) || '');
    if (t && url.indexOf('/api/') === 0) {
      init = init || {};
      var h = new Headers(init.headers || {});
      h.set('Authorization', 'Bearer ' + t);
      init.headers = h;
      return orig.call(window, input, init).then(function (res) {
        if (res.status === 401) {
          try { sessionStorage.removeItem('gmskit-token'); } catch (e) {}
          location.replace('/');
        }
        return res;
      });
    }
    return orig.call(window, input, init);
  };
  var out = document.createElement('a');
  out.textContent = 'Sign out';
  out.href = '/';
  out.style.cssText = 'position:fixed;top:.75rem;right:.75rem;z-index:99;background:#334155;color:#e2e8f0;'
    + 'padding:.35rem .8rem;border-radius:8px;font-size:.8rem;text-decoration:none';
  out.addEventListener('click', function () {
    try { sessionStorage.removeItem('gmskit-token'); } catch (e) {}
  });
  document.addEventListener('DOMContentLoaded', function () { document.body.appendChild(out); });
})();
</script>"""
