"""Optional REST API mode (FastAPI extra).

This is a separate, clearly marked extra.  Install with:

    pip install -r requirements-extra.txt
    uvicorn rugshield.integrations.api:app --host 127.0.0.1 --port 8000

Then:
    GET  /health
    GET  /scan/{chain}/{address}
    POST /scan   {"address": "0x...", "chain": "eth"}

Security notes: bind to localhost unless you add your own auth and
rate limiting in front.  The API is read-only, like the CLI.
"""

from __future__ import annotations

import asyncio


def create_app():
    """Build the FastAPI app. Raises RuntimeError with install
    instructions when the optional extra is not installed."""
    try:
        from fastapi import FastAPI, HTTPException
        from pydantic import BaseModel
    except ImportError:
        raise RuntimeError(
            "REST API mode needs the optional extra: "
            "pip install -r requirements-extra.txt")

    from ..scanner import scan

    class ScanRequest(BaseModel):
        address: str
        chain: str = "eth"
        timeout: float = 20.0

    app = FastAPI(title="RUGSHIELD Pro API", version="3.0.6",
                  description="Smart Contract Rug-Pull Detector "
                              "by DARK IBRAHIM (defensive, read-only)")

    @app.get("/health")
    async def health():
        return {"status": "ok", "tool": "RUGSHIELD Pro",
                "version": "3.0.6", "author": "DARK IBRAHIM"}

    async def run_scan(address: str, chain: str, timeout: float):
        try:
            result = await asyncio.to_thread(
                scan, address, chain, timeout)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return result.to_dict()

    @app.get("/scan/{chain}/{address}")
    async def scan_get(chain: str, address: str, timeout: float = 20.0):
        return await run_scan(address, chain, timeout)

    @app.post("/scan")
    async def scan_post(request: ScanRequest):
        return await run_scan(request.address, request.chain,
                              request.timeout)

    return app


try:
    app = create_app()
except RuntimeError:
    app = None  # extra not installed; CLI works without it
