"""WebSocket management, real-time client broadcasting, and background task tracking."""
import asyncio
import json
import logging
import time
from typing import List, Dict, Any, Optional

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from keenguard.core.scheduler import scheduler
from keenguard.db.models import SecurityEvent
from keenguard.web.state import (
    get_audit_manager,
    get_sniffer,
    get_router_health,
)

logger = logging.getLogger("keenguard.web.ws")

router = APIRouter(tags=["ws"])

# Retain strong references to background tasks so Python's GC does not terminate them
_background_tasks: set[Any] = set()
_main_loop: Optional[asyncio.AbstractEventLoop] = None


def set_main_loop(loop: asyncio.AbstractEventLoop):
    global _main_loop
    _main_loop = loop


def create_tracked_task(coro) -> Any:
    """Create an asyncio Task and retain a strong reference until completion to prevent GC collection.
    Thread-safe: if called from a background worker thread (like Scapy's sniffer thread),
    it safely schedules the coroutine onto the main event loop using run_coroutine_threadsafe.
    """
    global _main_loop
    try:
        loop = asyncio.get_running_loop()
        _main_loop = loop
        task = loop.create_task(coro)
        _background_tasks.add(task)
        task.add_done_callback(_background_tasks.discard)
        return task
    except RuntimeError:
        # No running event loop in current thread (e.g. Scapy sniffer worker thread)
        loop = _main_loop
        if loop is not None and loop.is_running():
            async def _tracked():
                t = asyncio.current_task()
                if t:
                    _background_tasks.add(t)
                    t.add_done_callback(_background_tasks.discard)
                return await coro

            return asyncio.run_coroutine_threadsafe(_tracked(), loop)
        else:
            logger.debug("Cannot schedule background task '%s': main event loop is not active", coro)
            try:
                coro.close()
            except Exception:
                pass
            return None


class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: Dict[str, Any]):
        for conn in list(self.active_connections):
            try:
                await conn.send_json(message)
            except Exception:
                self.disconnect(conn)


ws_manager = ConnectionManager()


async def broadcast_event(event: SecurityEvent):
    """Helper to broadcast a security event to all active WebSocket clients."""
    ev_dict = event.to_dict() if hasattr(event, "to_dict") else dict(event)
    await ws_manager.broadcast({
        "type": "security_event",
        "event": ev_dict
    })


_last_ws_poll_time: float = 0.0
REFRESH_DEBOUNCE_SECONDS: float = 3.0
MAX_WS_MESSAGES_PER_SECOND: int = 30


@router.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    # DNS-rebinding protection: reject untrusted public DNS names in the Host header
    from keenguard.web.auth import is_trusted_host_header
    if not is_trusted_host_header(websocket.headers.get("host")):
        logger.warning("Rejected WebSocket with untrusted Host header: %r", websocket.headers.get("host"))
        await websocket.close(code=1008)
        return

    # CSWSH Protection: validate Origin header if present
    origin = websocket.headers.get("origin")
    if origin:
        from urllib.parse import urlparse
        parsed_origin = urlparse(origin)
        origin_host = parsed_origin.netloc.lower()
        req_host = (websocket.headers.get("host") or "").lower()

        parsed_req = urlparse("//" + req_host) if req_host else None
        origin_hostname = (parsed_origin.hostname or "").lower()
        origin_port = parsed_origin.port
        req_hostname = (parsed_req.hostname or "").lower() if parsed_req else ""
        req_port = parsed_req.port if parsed_req else None

        ports_match = (req_hostname == "testserver") or (origin_port == req_port)
        hosts_match = (
            (origin_hostname and origin_hostname == req_hostname)
            or (origin_hostname in ("localhost", "127.0.0.1", "::1") and req_hostname in ("localhost", "127.0.0.1", "::1", "testserver"))
        )
        is_same_host = (origin_host == req_host) or (hosts_match and ports_match)
        if not is_same_host:
            logger.warning(
                "CSWSH blocked: rejected WebSocket connection with origin '%s' (Host: '%s')",
                origin,
                req_host,
            )
            await websocket.close(code=1008)
            return

    # Verify authentication for LAN clients
    from keenguard.config import settings
    from keenguard.web.auth import (
        is_auth_required,
        is_localhost_ip,
        validate_session,
        get_client_ip,
        COOKIE_NAME,
    )

    client_ip = get_client_ip(websocket)
    if is_auth_required():
        is_local = is_localhost_ip(client_ip)
        if not (settings.web_auth_exempt_localhost and is_local):
            token = websocket.cookies.get(COOKIE_NAME)
            if not token:
                auth_hdr = websocket.headers.get("authorization")
                if auth_hdr and auth_hdr.lower().startswith("bearer "):
                    token = auth_hdr[7:].strip()
            if not token:
                subproto = websocket.headers.get("sec-websocket-protocol")
                if subproto:
                    for part in subproto.split(","):
                        p = part.strip()
                        if p.lower() != "bearer" and validate_session(p):
                            token = p
                            break

            if not validate_session(token):
                logger.warning("Rejected unauthorized WebSocket connection from %s", client_ip)
                await websocket.close(code=1008)
                return

    await ws_manager.connect(websocket)
    router_health = get_router_health()
    sniffer = get_sniffer()
    audit_manager = get_audit_manager()

    # Import do_keenetic_poll dynamically to avoid circular import issues
    from keenguard.web.workers import do_keenetic_poll
    from keenguard.core.classifier import is_valid_mac

    global _last_ws_poll_time
    recent_msg_timestamps: List[float] = []

    try:
        while True:
            raw_data = await websocket.receive_text()
            now = time.time()
            recent_msg_timestamps = [t for t in recent_msg_timestamps if now - t < 1.0]
            if len(recent_msg_timestamps) >= MAX_WS_MESSAGES_PER_SECOND:
                await websocket.send_json({
                    "type": "error",
                    "message": f"Rate limit exceeded (max {MAX_WS_MESSAGES_PER_SECOND} msgs/sec)"
                })
                await asyncio.sleep(0.2)
                continue
            recent_msg_timestamps.append(now)

            try:
                msg = json.loads(raw_data)
                cmd = msg.get("command") or msg.get("type")
                if cmd in ("ping", "heartbeat"):
                    await websocket.send_json({"type": "pong", "timestamp": time.time()})
                elif cmd == "get_status":
                    await websocket.send_json({
                        "type": "status_response",
                        "connected": router_health.is_connected,
                        "model": router_health.model,
                        "version": router_health.version,
                        "sniffer_active": sniffer.is_running,
                        "scheduler_active": scheduler.is_running,
                        "timestamp": time.time()
                    })
                elif cmd == "refresh":
                    if now - _last_ws_poll_time < REFRESH_DEBOUNCE_SECONDS:
                        await websocket.send_json({
                            "type": "refresh_ack",
                            "status": "debounced",
                            "message": f"Polling already requested within last {REFRESH_DEBOUNCE_SECONDS}s"
                        })
                    else:
                        _last_ws_poll_time = now
                        create_tracked_task(do_keenetic_poll())
                        await websocket.send_json({"type": "refresh_ack", "status": "polling_started"})
                elif cmd == "start_audit":
                    mac = msg.get("mac")
                    if not mac or not is_valid_mac(mac):
                        await websocket.send_json({"type": "error", "message": f"Valid MAC address is required for start_audit (received: {mac})"})
                        continue

                    try:
                        raw_duration = msg.get("duration", 60)
                        duration = int(raw_duration)
                    except (ValueError, TypeError):
                        await websocket.send_json({
                            "type": "error",
                            "message": f"Invalid duration value: {msg.get('duration')}. Must be an integer."
                        })
                        continue

                    if not (10 <= duration <= 3600):
                        await websocket.send_json({
                            "type": "error",
                            "message": f"Duration out of range ({duration}s). Must be between 10 and 3600 seconds."
                        })
                        continue

                    create_tracked_task(audit_manager.start_audit(mac=mac, duration_seconds=duration))
                    await websocket.send_json({"type": "audit_started", "mac": mac, "duration": duration})
                elif cmd == "stop_audit":
                    mac = msg.get("mac")
                    if not mac or not is_valid_mac(mac):
                        await websocket.send_json({"type": "error", "message": f"Valid MAC address is required for stop_audit (received: {mac})"})
                    else:
                        create_tracked_task(audit_manager.stop_audit(mac))
                        await websocket.send_json({"type": "audit_stopped", "mac": mac})
                else:
                    await websocket.send_json({"type": "ack", "received": cmd})
            except json.JSONDecodeError:
                if raw_data.strip().lower() in ("ping", "health"):
                    await websocket.send_json({"type": "pong", "timestamp": time.time()})
                else:
                    await websocket.send_json({"type": "ack", "received": raw_data})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
