# Render.com Single-Service Deployment Guide
# Engine + Gateway in one Docker container

## Overview
This setup runs both the Google Maps Scraper Engine and the Supabase Auth Gateway
in a single Render.com web service. The engine listens on 127.0.0.1:8080 (internal),
and the gateway proxies authenticated requests to the engine.

## Dockerfile
The `Dockerfile.render` handles both services in one container:

- Engine: `python engine/serve.py --port 8080` → loopback **127.0.0.1:8080** (never public)
- Gateway: `uvicorn --factory gateway.serve:app_factory --host 0.0.0.0 --port ${PORT:-8090}`
  → listens on Render's assigned `$PORT` (8090 is only the local fallback)

The gateway finds the engine at `http://127.0.0.1:$SCRAPER_PORT` (default 8080, or
`GATEWAY_ENGINE_URL` to override).

## Environment Variables (Render Dashboard)
Set these in your Render service's "Environment" section:

### Required:
```
SUPABASE_URL=https://isyxokxetdtydkrjsoav.supabase.co
SUPABASE_PUBLISHABLE_KEY=<your publishable key>
SUPABASE_JWKS_URL=https://isyxokxetdtydkrjsoav.supabase.co/auth/v1/.well-known/jwks.json
```

### Optional:
```
SCRAPER_PORT=8080               # engine port (change Dockerfile CMD if you change it)
GATEWAY_ENGINE_API_KEY=<key>    # engine key injected into /api/v1/jobs calls
```

Don't set `PORT` — Render assigns it automatically and the Dockerfile picks it up.
`SUPABASE_SECRET_KEY` / `SUPABASE_POSTGRES_PASSWORD` are for the local
`gateway/manage.py` provisioning CLI only; keep them out of the Render service env.

## How It Works
1. **Engine** starts on 127.0.0.1:8080 inside the container
   - Refuses foreign Host/Origin (security boundary)
   - Listens for scraping jobs, serves business data

2. **Gateway** starts on 0.0.0.0:$GA_PORT
   - Verifies Supabase access tokens (JWKS)
   - Proxies /api/v1/* calls to the engine with X-API-Key
   - Serves sign-in page at `/` and `/forgot-password`
   - `/api/whoami` returns current user info

3. **Browser flow**:
   - User visits `https://your-service.on.render.com/`
   - Sees Supabase sign-in page (embeds publishable key)
   - Signs in with Supabase email/password
   - Gateway verifies token, proxies API calls to engine
   - Scraped data shows in the UI

## Render.com Service Setup

1. **Push code to GitHub**
2. **New Web Service** on Render:
   - Select your GitHub repo
   - Build Command: N/A (Dockerfile used)
   - Start Command: Docker auto-detected from Dockerfile.render
   - Dockerfile path: `Dockerfile.render`
3. **Add Environment Variables** as listed above
4. **Deploy**

## Port Mapping (Render handles this)
- Render assigns a random `$PORT` (e.g., 12345)
- The Dockerfile exposes both 8080 and 8090
- Render maps its `$PORT` to the CMD's `$GA_PORT` (8090)
- Engine's 8080 is internal only (127.0.0.1)

## Testing After Deploy
- Visit: `https://your-service.on.render.com/`
- Sign-in page should appear with Supabase embed
- Create an operator account via `manage.py create-user` or Supabase dashboard
- Use the gateway API with a Bearer token (Supabase access token)

## Security Notes
- The engine stays 127.0.0.1-only inside the container
- The gateway is the only entry point (public-facing)
- Supabase handles all auth (email/password, sessions, etc.)
- Operator engine API keys are stored in Supabase `engine_users` table
- Emails/phones scraped are personal data — comply with privacy laws

## Troubleshooting
- **Sign-in page shows but API calls fail**: Check that SUPABASE_* env vars are set correctly
- **401 on API calls**: Ensure you're sending `Authorization: Bearer <supabase-token>`
- **Engine crashes**: Check Render logs for Chromium/Chrome errors
- **Gateway 502**: Engine may not be running; check that `$PORT` is correct
