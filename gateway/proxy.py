"""Forward authenticated /api/v1/* calls to the local engine.

The engine answers 127.0.0.1 only and (when SCRAPER_API_KEY is set) wants that
key in X-API-Key. The gateway holds the key (GATEWAY_ENGINE_API_KEY, falling
back to the kit's SCRAPER_API_KEY) and injects it after checking the caller's
Supabase token, so the engine itself never faces the public internet.
"""

from __future__ import annotations

import httpx
from fastapi import Request
from starlette.responses import JSONResponse, Response

# Hop-by-hop and request-identity headers must not leak into the engine call.
_STRIP = {
    "host", "origin", "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
    "x-api-key", "authorization", "cookie", "if-modified-since",
}

_FORWARD_CONTENT = "content-disposition"


class EngineProxy:
    """One AsyncClient per gateway process, shared by all requests."""

    def __init__(self, client: httpx.AsyncClient) -> None:
        self._client = client

    @staticmethod
    def _out_headers(request: Request, api_key: str | None) -> dict[str, str]:
        out: dict[str, str] = {}
        for key, value in request.headers.items():
            lower = key.lower()
            if lower in _STRIP:
                continue
            # content-length is recomputed by httpx from the body it sends.
            if lower == "content-length":
                continue
            out[key] = value
        if api_key:
            out["X-API-Key"] = api_key
        return out

    async def forward(
        self,
        request: Request,
        target_path: str,
        api_key: str | None,
    ) -> Response:
        body = await request.body()
        upstream_headers = self._out_headers(request, api_key)
        query = str(request.url.query)  # keep ?q=… and ?format=… on the engine
        url = target_path + (f"?{query}" if query else "")
        try:
            upstream = await self._client.request(
                request.method,
                url,
                content=body,
                headers=upstream_headers,
            )
        except httpx.HTTPError as exc:
            return JSONResponse(
                status_code=502,
                content={"error": f"engine unreachable: {type(exc).__name__}"},
            )
        response = Response(
            content=upstream.content,
            status_code=upstream.status_code,
            media_type=upstream.headers.get("content-type").split(";")[0]
            if upstream.headers.get("content-type")
            else None,
        )
        disposition = upstream.headers.get("content-disposition")
        if disposition:
            response.headers["content-disposition"] = disposition
        # Engine errors come back as JSON; surface them verbatim so callers
        # see the same messages the scripts get.
        return response

    async def fetch_html(self, path: str, api_key: str | None) -> str:
        """Fetch an engine page as text (used to serve the engine's own UI)."""
        headers = {"X-API-Key": api_key} if api_key else {}
        upstream = await self._client.get(path, headers=headers)
        upstream.raise_for_status()
        return upstream.text

    async def aclose(self) -> None:
        await self._client.aclose()
