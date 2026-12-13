"""FastAPI application for in-memory log analysis."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .analyzer import Analyzer
from .parser import LogParser
from .reports import build_report

MAX_REQUEST_BYTES = 1_048_576
REQUEST_FILE = "request.log"
STATIC_DIR = Path(__file__).with_name("static")


class AnalyzeRequest(BaseModel):
    """JSON body accepted by ``POST /api/analyze``."""

    log_text: str = Field(min_length=1)


class RequestSizeLimit:
    """Reject oversized bodies before parsing or retaining them in application state."""

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length")
        if content_length:
            try:
                if int(content_length) > self.max_bytes:
                    await JSONResponse(
                        {"detail": "Request body exceeds the 1 MiB limit."}, status_code=413
                    )(scope, receive, send)
                    return
            except ValueError:
                await JSONResponse({"detail": "Invalid Content-Length header."}, status_code=400)(
                    scope, receive, send
                )
                return

        received = 0

        async def limited_receive() -> Dict[str, Any]:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _RequestTooLarge
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _RequestTooLarge:
            await JSONResponse(
                {"detail": "Request body exceeds the 1 MiB limit."}, status_code=413
            )(scope, receive, send)


class _RequestTooLarge(Exception):
    pass


app = FastAPI(title="CloudLog Sentinel API", version="0.2.0")
app.add_middleware(RequestSizeLimit, max_bytes=MAX_REQUEST_BYTES)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    """Serve the same-origin analysis workspace."""
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> Dict[str, str]:
    """Return a lightweight service health response."""
    return {"status": "ok"}


@app.post("/api/analyze")
def analyze(payload: AnalyzeRequest) -> Dict[str, Any]:
    """Analyze submitted log text without writing it to disk or retaining it."""
    if not payload.log_text.strip():
        raise HTTPException(status_code=422, detail="log_text must not be empty or whitespace.")

    parser = LogParser(default_year=datetime.now(timezone.utc).year)
    parsed = parser.parse_lines(payload.log_text.splitlines(), file=REQUEST_FILE)
    result = Analyzer(parser=parser).analyze_events(
        parsed.events,
        files=[REQUEST_FILE],
        skipped_lines={REQUEST_FILE: parsed.skipped_lines} if parsed.skipped_lines else {},
    )
    return build_report(result)
