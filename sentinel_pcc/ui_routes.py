"""Safe FastAPI static SPA router for the Sentinel-PCC Layer 4 Operations Dashboard."""

from __future__ import annotations

import mimetypes
import os
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

__all__ = ["create_ui_router"]

# Explicit MIME overrides guard against Windows registry mapping `.js` -> `text/plain`.
_MIME_OVERRIDES: dict[str, str] = {
    ".js": "application/javascript",
    ".mjs": "application/javascript",
    ".css": "text/css",
    ".html": "text/html",
    ".svg": "image/svg+xml",
    ".json": "application/json",
    ".webmanifest": "application/manifest+json",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".ico": "image/x-icon",
    ".icns": "image/icns",
    ".woff2": "font/woff2",
}

_RESERVED_FIRST_SEGMENTS = frozenset({"api", "health", "docs", "redoc", "openapi.json"})
_FILE_EXT_NO_SPA_FALLBACK = frozenset(
    {
        ".js",
        ".mjs",
        ".css",
        ".map",
        ".svg",
        ".png",
        ".jpg",
        ".jpeg",
        ".ico",
        ".woff",
        ".woff2",
        ".json",
        ".webmanifest",
        ".icns",
        ".html",
        ".py",
        ".yaml",
        ".yml",
        ".toml",
        ".md",
        ".txt",
        ".env",
        ".db",
        ".sqlite",
    }
)


def _resolve_dist_dir(dist_dir: str | Path | None) -> Path:
    if dist_dir is not None:
        return Path(dist_dir).resolve()
    env_dir = os.getenv("SENTINEL_DASHBOARD_DIST")
    if env_dir:
        return Path(env_dir).resolve()
    return (Path(__file__).resolve().parent.parent / "dashboard" / "dist").resolve()


def _media_type_for(path: Path) -> str | None:
    suffix = path.suffix.lower()
    if suffix in _MIME_OVERRIDES:
        return _MIME_OVERRIDES[suffix]
    guessed, _ = mimetypes.guess_type(str(path))
    return guessed


def create_ui_router(dist_dir: str | Path | None = None) -> APIRouter:
    """Create an APIRouter serving built dashboard assets with SPA fallback.

    Returns an empty APIRouter when ``dist_dir`` or ``index.html`` does not exist
    so headless backend tests never fail before the frontend bundle is built.
    """
    router = APIRouter(tags=["ui"])
    resolved_dist = _resolve_dist_dir(dist_dir)
    index_file = resolved_dist / "index.html"

    if not resolved_dist.is_dir() or not index_file.is_file():
        return router

    @router.get("/", include_in_schema=False)
    def serve_dashboard_index() -> FileResponse:
        return FileResponse(
            index_file,
            media_type="text/html",
            headers={"Cache-Control": "no-cache"},
        )

    @router.get("/{full_path:path}", include_in_schema=False)
    def serve_dashboard_spa(full_path: str) -> FileResponse:
        rel_path = full_path.lstrip("/")
        if not rel_path:
            return FileResponse(
                index_file,
                media_type="text/html",
                headers={"Cache-Control": "no-cache"},
            )

        if "\x00" in rel_path:
            raise HTTPException(status_code=404, detail="Not Found")

        rel_parts = Path(rel_path).parts
        first_segment = rel_path.split("/", 1)[0]
        if first_segment in _RESERVED_FIRST_SEGMENTS or any(part.startswith(".") or part == ".." for part in rel_parts):
            raise HTTPException(status_code=404, detail="Not Found")

        try:
            candidate = (resolved_dist / rel_path).resolve()
        except OSError as exc:
            raise HTTPException(status_code=404, detail="Not Found") from exc

        if not candidate.is_relative_to(resolved_dist):
            raise HTTPException(status_code=404, detail="Not Found")

        if candidate.is_file():
            if first_segment == "assets":
                headers = {"Cache-Control": "public, max-age=31536000, immutable"}
            elif rel_path == "sw.js":
                headers = {
                    "Cache-Control": "no-cache",
                    "Service-Worker-Allowed": "/",
                }
            else:
                headers = {"Cache-Control": "no-cache"}
            return FileResponse(
                candidate,
                media_type=_media_type_for(candidate),
                headers=headers,
            )

        if first_segment == "assets" or Path(rel_path).suffix.lower() in _FILE_EXT_NO_SPA_FALLBACK:
            raise HTTPException(status_code=404, detail="Static asset not found")

        return FileResponse(
            index_file,
            media_type="text/html",
            headers={"Cache-Control": "no-cache"},
        )

    return router
