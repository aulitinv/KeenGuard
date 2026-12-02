"""FastAPI application providing REST endpoints and WebSockets for KeenGuard."""
import logging
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from keenguard.config import settings

# Authentication & LAN access guard
from keenguard.web.routes.auth import is_request_authorized
from keenguard.web.auth import is_trusted_host_header

# Core singletons and database
from keenguard.db.database import db
from keenguard.core.keenetic import keenetic_client
from keenguard.core.sniffer import sniffer
from keenguard.core.audit import audit_manager

# WebSocket and task tracking
from keenguard.web.ws import (
    ConnectionManager,
    ws_manager,
    set_main_loop,
    _main_loop,
    create_tracked_task,
    _background_tasks,
    broadcast_event,
    router as ws_router,
)

# Background workers, health monitoring, and lifespan
from keenguard.web.workers import (
    RouterHealthMonitor,
    router_health,
    do_keenetic_poll,
    _poll_counter,
    _handle_sniffer_event,
    lifespan,
)

# Modular REST routers
from keenguard.web.routes import all_routers
from keenguard.web.routes.security import check_ip_cdn_status

logger = logging.getLogger("keenguard.web")

# Initialize FastAPI application
app = FastAPI(
    title="KeenGuard",
    description="Network Security & Monitoring for Keenetic",
    version="1.0.0",
    lifespan=lifespan,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
async def serve_index():
    if getattr(settings, "dev_reload", False):
        try:
            from keenguard.web.builder import build_index_html
            build_index_html()
        except Exception as e:
            logger.debug("Automatic index.html compilation error: %s", e)
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return {"message": "KeenGuard backend is active. Web UI index.html not found."}


FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
    'stroke="#6366f1" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
    '<path d="m9 12 2 2 4-4"/></svg>'
)


@app.get("/favicon.ico")
async def serve_favicon():
    from fastapi.responses import Response
    return Response(content=FAVICON_SVG, media_type="image/svg+xml")


PUBLIC_EXACT_PATHS = {
    "/",
    "/favicon.ico",
    "/api/auth/login",
    "/api/auth/status",
    "/api/auth/logout",
}

PUBLIC_PATH_PREFIXES = (
    "/static/",
)

# Interactive API docs expose the whole API surface: they require authentication like /api/*.
DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")

# The UI relies on inline event handlers and CDN scripts (Tailwind, Lucide, Chart.js), so script-src
# keeps 'unsafe-inline'; the rest of the policy still blocks exfiltration (connect-src), plugins,
# <base> hijacking, foreign form targets and framing.
CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://unpkg.com https://cdn.jsdelivr.net",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])


def _is_docs_path(path: str) -> bool:
    return path in DOCS_PATHS or path.startswith("/docs/")


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Adds standard security hardening headers to all HTTP responses."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if not _is_docs_path(request.url.path):  # Swagger UI needs inline scripts from a CDN
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    return response


@app.middleware("http")
async def web_auth_middleware(request: Request, call_next):
    """Guards protected REST endpoints from unauthorized LAN access.
    Requests from localhost are exempt by default.
    Static assets, index page, and auth endpoints are always accessible.
    """
    path = request.url.path

    # Public exemptions
    if path in PUBLIC_EXACT_PATHS or any(path.startswith(prefix) for prefix in PUBLIC_PATH_PREFIXES):
        return await call_next(request)

    # CORS pre-flight
    if request.method == "OPTIONS":
        return await call_next(request)

    # Enforce authentication on all protected API routes
    if path.startswith("/api/") or _is_docs_path(path):
        if not is_request_authorized(request):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Требуется авторизация", "auth_required": True},
                headers={"WWW-Authenticate": "Bearer"},
            )

    return await call_next(request)


@app.middleware("http")
async def host_header_guard_middleware(request: Request, call_next):
    """DNS-rebinding protection: reject requests whose Host is an untrusted public DNS name.

    Registered last so it runs first (outermost), before any auth-exemption logic.
    """
    if not is_trusted_host_header(request.headers.get("host")):
        logger.warning("Rejected request with untrusted Host header: %r", request.headers.get("host"))
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Invalid Host header. Add this name to TRUSTED_HOSTS in .env to allow it."},
        )
    return await call_next(request)


# Mount all modular routers
app.include_router(ws_router)
for router in all_routers:
    app.include_router(router)

__all__ = [
    "app",
    "lifespan",
    "db",
    "keenetic_client",
    "audit_manager",
    "sniffer",
    "router_health",
    "ws_manager",
    "ConnectionManager",
    "RouterHealthMonitor",
    "do_keenetic_poll",
    "_poll_counter",
    "create_tracked_task",
    "_background_tasks",
    "_main_loop",
    "set_main_loop",
    "_handle_sniffer_event",
    "check_ip_cdn_status",
    "broadcast_event",
]
