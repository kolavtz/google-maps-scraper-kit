"""Run the gateway: `python3 gateway/serve.py` (uvicorn, bound to 127.0.0.1 by default).

In production it sits behind TLS at the edge (nginx/caddy) and forwards / to here.
"""

import os

import uvicorn

from gateway.app import create_app


def app_factory():
    """uvicorn factory: `uvicorn --factory gateway.serve:app_factory`."""
    return create_app()


def main() -> None:
    host = os.environ.get("GATEWAY_HOST", "0.0.0.0")  # behind the edge LB; not the public front itself
    port = int(os.environ.get("GATEWAY_PORT", "8090"))
    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    main()
