"""System status, Keenetic connection settings, policies, Telegram, and IoT storage configuration."""
import asyncio
import json
import logging
from typing import Optional, Dict, Any
import httpx

from fastapi import APIRouter, Body, HTTPException, Request
from pydantic import BaseModel

from keenguard.config import (
    settings,
    save_env_router_credentials,
    save_env_openwrt_credentials,
    save_env_telegram_settings,
    persist_web_auth_settings,
)
from keenguard.web.auth import (
    BruteForceGuard,
    get_client_ip,
    hash_password,
    is_auth_required,
    verify_password,
    revoke_all_sessions,
)
from keenguard.web.routes.auth import get_current_session_token
from keenguard.core.forensics import forensics
from keenguard.core.notifier import notifier
from keenguard.core.profiles import PROFILE_TEMPLATES
from keenguard.web.state import (
    get_db,
    get_keenetic_client,
    get_sniffer,
    get_router_health,
)
from keenguard.web.ws import create_tracked_task
from keenguard.web.workers import do_keenetic_poll

logger = logging.getLogger("keenguard.web.routes.settings")

router = APIRouter(tags=["settings"])


class SettingsUpdate(BaseModel):
    router_type: Optional[str] = None
    router_host: Optional[str] = None
    router_user: Optional[str] = None
    router_password: Optional[str] = None
    openwrt_host: Optional[str] = None
    openwrt_port: Optional[int] = None
    openwrt_use_https: Optional[bool] = None
    openwrt_username: Optional[str] = None
    openwrt_password: Optional[str] = None
    night_mode_start_hour: Optional[int] = None
    night_mode_end_hour: Optional[int] = None
    night_mode_auto_block_wan: Optional[bool] = None
    night_mode_tv_inactivity_minutes: Optional[int] = None
    night_mode_notify_tv_never_slept: Optional[bool] = None
    night_mode_notify_tv_active: Optional[bool] = None
    telegram_bot_token: Optional[str] = None
    telegram_chat_id: Optional[str] = None
    telegram_enabled: Optional[bool] = None
    telegram_api_url: Optional[str] = None
    telegram_proxy: Optional[str] = None
    new_device_action: Optional[str] = None
    new_device_policy_mode: Optional[str] = None
    new_device_category_policies: Optional[Dict[str, Any]] = None
    audit_auto_quarantine_suspicious: Optional[bool] = None
    new_device_quarantine_wan: Optional[bool] = None
    new_device_isolate_lan: Optional[bool] = None
    new_device_auto_audit: Optional[bool] = None
    new_device_audit_duration: Optional[int] = None
    digest_enabled: Optional[bool] = None
    digest_schedule_hour: Optional[int] = None
    digest_condition: Optional[str] = None
    scheduled_audit_enabled: Optional[bool] = None
    scheduled_audit_hour: Optional[int] = None
    scheduled_audit_scope: Optional[str] = None
    scheduled_audit_duration: Optional[int] = None
    tv_wake_pre_record_seconds: Optional[int] = None
    tv_wake_post_record_seconds: Optional[int] = None
    tv_day_tracking_mode: Optional[str] = None
    tv_wake_trigger_ttl_seconds: Optional[int] = None
    camera_notify_wan_stream: Optional[bool] = None
    camera_notify_lan_stream: Optional[bool] = None
    camera_upload_threshold_kbps: Optional[float] = None
    auto_quarantine_scope: Optional[str] = None
    mac_conflict_detection_enabled: Optional[bool] = None
    notification_dedup_window_seconds: Optional[int] = None
    iot_payload_capture_enabled: Optional[bool] = None
    iot_payload_max_storage_gb: Optional[float] = None
    iot_payload_retention_days: Optional[int] = None
    web_host: Optional[str] = None
    web_auth_enabled: Optional[str] = None
    web_auth_exempt_localhost: Optional[bool] = None
    sniffer_mode: Optional[str] = None
    current_password: Optional[str] = None  # required to weaken web access protection


def _mask_secret(val: Optional[str]) -> str:
    if not val:
        return ""
    if len(val) <= 4:
        return "••••"
    return "••••••••"


def _mask_proxy_url(proxy: Optional[str]) -> Optional[str]:
    if not proxy or "@" not in proxy:
        return proxy
    try:
        from urllib.parse import urlparse, urlunparse
        parsed = urlparse(proxy)
        if parsed.password:
            netloc = f"{parsed.username}:••••••••@{parsed.hostname}"
            if parsed.port:
                netloc += f":{parsed.port}"
            return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
    except Exception:
        pass
    return proxy


class NetworkAccessUpdateRequest(BaseModel):
    web_host: Optional[str] = None
    web_auth_enabled: Optional[str] = None
    web_auth_exempt_localhost: Optional[bool] = None
    old_password: Optional[str] = None
    new_password: Optional[str] = None
    current_password: Optional[str] = None  # required to weaken web access protection


async def _require_password_for_weakening(
    request: Request,
    provided_password: Optional[str],
    *,
    new_host: Optional[str] = None,
    new_auth_mode: Optional[str] = None,
    new_exempt_localhost: Optional[bool] = None,
) -> None:
    """Requires re-entering the admin password before web access protection is weakened.

    Weakening = exposing the UI to the LAN (web_host -> 0.0.0.0), turning auth off,
    or exempting localhost from auth. Unchanged values (the UI re-sends them on every
    save) and strengthening changes never need a password. Wrong attempts feed the
    same brute-force lockout as /api/auth/login.
    """
    weakening = []
    if new_host and new_host.strip() == "0.0.0.0" and settings.web_host != "0.0.0.0":
        weakening.append("web_host")
    if new_auth_mode is not None:
        current_mode = (settings.web_auth_enabled or "auto").strip().lower()
        if new_auth_mode.strip().lower() in ("false", "0") and current_mode not in ("false", "0", "no", "off"):
            weakening.append("web_auth_enabled")
    if new_exempt_localhost is True and not settings.web_auth_exempt_localhost:
        weakening.append("web_auth_exempt_localhost")
    if not weakening:
        return

    stored = settings.web_password_hash or settings.web_password
    if not stored:
        return  # no admin password configured yet: nothing to verify against

    client_ip = get_client_ip(request)
    locked, remaining = BruteForceGuard.is_locked(client_ip)
    if locked:
        raise HTTPException(
            status_code=429,
            detail=f"Слишком много неверных попыток. Повторите через {remaining // 60 + 1} мин.",
        )
    if not provided_password or not await asyncio.to_thread(verify_password, provided_password, stored):
        if provided_password:
            BruteForceGuard.record_failure(client_ip)
        raise HTTPException(
            status_code=403,
            detail="Для ослабления защиты веб-доступа (" + ", ".join(weakening) + ") введите текущий пароль администратора (поле «Текущий пароль» в настройках веб-доступа) и повторите сохранение.",
        )
    BruteForceGuard.record_success(client_ip)


def _require_token_for_telegram_endpoint_change(s: "SettingsUpdate") -> None:
    """Blocks silent redirection of the stored bot token to another API URL / proxy.

    Mirrors the protection in /api/telegram/test: when api_url or proxy changes,
    the token must be supplied explicitly in the same request.
    """
    saved_api = (settings.telegram_api_url or "https://api.telegram.org").strip().rstrip("/")
    api_changed = False
    if s.telegram_api_url is not None:
        new_api = (s.telegram_api_url.strip() or "https://api.telegram.org").rstrip("/")
        api_changed = new_api != saved_api

    proxy_changed = False
    if s.telegram_proxy is not None:
        new_proxy = s.telegram_proxy.strip()
        if new_proxy and "••" not in new_proxy:
            proxy_changed = new_proxy != (settings.telegram_proxy or "")

    if not (api_changed or proxy_changed):
        return
    token = (s.telegram_bot_token or "").strip()
    if not token or token.startswith("••"):
        raise HTTPException(
            status_code=400,
            detail="При изменении api_url или proxy необходимо явно указать token в теле запроса",
        )


class TestConnRequest(BaseModel):
    router_type: Optional[str] = "keenetic"
    router_host: Optional[str] = None
    router_user: Optional[str] = None
    router_password: Optional[str] = None
    openwrt_host: Optional[str] = None
    openwrt_port: Optional[int] = 80
    openwrt_username: Optional[str] = "root"
    openwrt_password: Optional[str] = None
    openwrt_use_https: Optional[bool] = False


class NewDevicePolicyUpdateRequest(BaseModel):
    mode: Optional[str] = "category"  # "global" or "category"
    policies: Optional[Dict[str, Any]] = None
    categories: Optional[Dict[str, Any]] = None
    global_policy: Optional[Dict[str, Any]] = None
    global_quarantine_wan: Optional[bool] = None
    global_isolate_lan: Optional[bool] = None
    global_auto_audit: Optional[bool] = None
    global_audit_duration: Optional[int] = None
    audit_auto_quarantine_suspicious: Optional[bool] = None


class TelegramTestRequest(BaseModel):
    token: Optional[str] = None
    chat_id: Optional[str] = None
    api_url: Optional[str] = None
    proxy: Optional[str] = None


@router.get("/api/status")
async def get_system_status():
    db = get_db()
    keenetic_client = get_keenetic_client()
    sniffer = get_sniffer()
    router_health = get_router_health()

    from keenguard.core.routers import router_manager
    backend = router_manager.get_backend()

    devices = await db.get_all_devices()
    recent_events = await db.get_recent_events(limit=5)
    online_count = sum(1 for d in devices if d.is_online)
    critical_events_count = sum(1 for e in recent_events if e.severity == "critical")

    router_host = getattr(backend, "host", settings.router_host)
    if backend.platform_id == "openwrt":
        router_ips = [router_host]
        router_macs = []
        has_pwd = bool(settings.openwrt_password)
    else:
        router_ips = list(keenetic_client.router_ips) if keenetic_client.router_ips else [keenetic_client.host, "192.168.1.1", "192.168.2.1"]
        router_macs = list(keenetic_client.router_macs) if keenetic_client.router_macs else []
        has_pwd = bool(keenetic_client.password or settings.router_password)

    wan_ip = getattr(router_health, "wan_ip", None)

    mem_info = getattr(router_health, "memory", None)

    return {
        "router": {
            "platform": backend.platform_id,
            "platform_name": backend.platform_name,
            "status": "ok" if router_health.is_connected else "error",
            "connected": bool(router_health.is_connected),
            "model": router_health.model or backend.platform_name,
            "version": router_health.version,
            "channel": "openwrt-release" if backend.platform_id == "openwrt" else "release",
            "host": router_host,
            "wan_ip": wan_ip,
            "memory": mem_info,
            "active_hosts": online_count,
            "router_ips": router_ips,
            "router_macs": router_macs,
            "has_password": has_pwd,
            "last_heartbeat": router_health.last_heartbeat.isoformat() if router_health.last_heartbeat else None,
            "error": router_health.last_error
        },
        "online_devices": online_count,
        "total_devices": len(devices),
        "critical_alerts": critical_events_count,
        "sniffer_running": sniffer.running,
        "sniffer": sniffer.get_status() if hasattr(sniffer, "get_status") else {"running": sniffer.running},
        "web_port": settings.web_port,
        "night_mode": forensics.is_night_time()
    }


@router.get("/api/sniffer/status")
async def get_sniffer_status():
    sniffer = get_sniffer()
    if hasattr(sniffer, "get_status"):
        return sniffer.get_status()
    return {"running": sniffer.running}


@router.get("/api/settings")
async def get_app_settings():
    keenetic_client = get_keenetic_client()
    return {
        "router_type": getattr(settings, "router_type", "keenetic"),
        "router_host": settings.router_host,
        "router_port": settings.router_port,
        "router_user": settings.router_user,
        "has_password": bool(settings.router_password or keenetic_client.password),
        "openwrt_host": getattr(settings, "openwrt_host", "192.168.1.1"),
        "openwrt_port": getattr(settings, "openwrt_port", 80),
        "openwrt_username": getattr(settings, "openwrt_username", "root"),
        "openwrt_use_https": getattr(settings, "openwrt_use_https", False),
        "has_openwrt_password": bool(settings.openwrt_password),
        "night_mode_start_hour": settings.night_mode_start_hour,
        "night_mode_end_hour": settings.night_mode_end_hour,
        "night_mode_auto_block_wan": getattr(settings, "night_mode_auto_block_wan", False),
        "night_mode_tv_inactivity_minutes": getattr(settings, "night_mode_tv_inactivity_minutes", 5),
        "night_mode_notify_tv_never_slept": getattr(settings, "night_mode_notify_tv_never_slept", True),
        "night_mode_notify_tv_active": getattr(settings, "night_mode_notify_tv_active", True),
        "tv_wake_pre_record_seconds": getattr(settings, "tv_wake_pre_record_seconds", 30),
        "tv_wake_post_record_seconds": getattr(settings, "tv_wake_post_record_seconds", 30),
        "tv_day_tracking_mode": getattr(settings, "tv_day_tracking_mode", "autonomous_only"),
        "tv_wake_trigger_ttl_seconds": getattr(settings, "tv_wake_trigger_ttl_seconds", 60),
        "camera_notify_wan_stream": getattr(settings, "camera_notify_wan_stream", True),
        "camera_notify_lan_stream": getattr(settings, "camera_notify_lan_stream", False),
        "camera_upload_threshold_kbps": getattr(settings, "camera_upload_threshold_kbps", 1500.0),
        "auto_quarantine_scope": getattr(settings, "auto_quarantine_scope", "iot_camera"),
        "mac_conflict_detection_enabled": getattr(settings, "mac_conflict_detection_enabled", True),
        "notification_dedup_window_seconds": getattr(settings, "notification_dedup_window_seconds", 60),
        "web_port": settings.web_port,
        "profiles": PROFILE_TEMPLATES,
        "telegram_bot_token": _mask_secret(settings.telegram_bot_token),
        "telegram_bot_token_set": bool(settings.telegram_bot_token),
        "telegram_chat_id": settings.telegram_chat_id,
        "telegram_enabled": settings.telegram_enabled,
        "telegram_api_url": settings.telegram_api_url,
        "telegram_proxy": _mask_proxy_url(settings.telegram_proxy),
        "new_device_policy_mode": getattr(settings, "new_device_policy_mode", "category"),
        "new_device_category_policies": getattr(settings, "new_device_category_policies", {}),
        "audit_auto_quarantine_suspicious": getattr(settings, "audit_auto_quarantine_suspicious", True),
        "new_device_action": settings.new_device_action,
        "new_device_quarantine_wan": settings.new_device_quarantine_wan,
        "new_device_isolate_lan": settings.new_device_isolate_lan,
        "new_device_auto_audit": settings.new_device_auto_audit,
        "new_device_audit_duration": settings.new_device_audit_duration,
        "digest_enabled": settings.digest_enabled,
        "digest_schedule_hour": settings.digest_schedule_hour,
        "digest_condition": settings.digest_condition,
        "scheduled_audit_enabled": settings.scheduled_audit_enabled,
        "scheduled_audit_hour": settings.scheduled_audit_hour,
        "scheduled_audit_scope": settings.scheduled_audit_scope,
        "scheduled_audit_duration": getattr(settings, "scheduled_audit_duration", 60),
        "iot_payload_capture_enabled": getattr(settings, "iot_payload_capture_enabled", True),
        "iot_payload_max_storage_gb": getattr(settings, "iot_payload_max_storage_gb", 1.0),
        "iot_payload_retention_days": getattr(settings, "iot_payload_retention_days", 7),
        "web_host": settings.web_host,
        "web_auth_enabled": settings.web_auth_enabled,
        "web_auth_exempt_localhost": settings.web_auth_exempt_localhost,
        "has_web_password": bool(settings.web_password_hash or settings.web_password),
        "sniffer_mode": getattr(settings, "sniffer_mode", "conntrack_passive"),
    }


@router.post("/api/test_connection")
async def test_keenetic_auth(req: TestConnRequest):
    db = get_db()
    keenetic_client = get_keenetic_client()
    router_health = get_router_health()

    r_type = (req.router_type or settings.router_type or "keenetic").lower()
    if r_type == "openwrt":
        from keenguard.core.routers.openwrt import OpenWrtBackend
        ow_host = req.openwrt_host or req.router_host or settings.openwrt_host
        ow_port = req.openwrt_port or 80
        ow_user = req.openwrt_username or req.router_user or settings.openwrt_username or "root"
        ow_supplied_pwd = req.openwrt_password.strip() if (req.openwrt_password and req.openwrt_password.strip()) else None
        if not ow_supplied_pwd and ow_host != settings.openwrt_host:
            # Never replay the stored router password to a host the caller just made up.
            return {"status": "error", "message": "Для нового адреса роутера укажите пароль: сохранённый пароль не отправляется на другой хост"}
        ow_pwd = ow_supplied_pwd if ow_supplied_pwd else settings.openwrt_password
        ow_https = bool(req.openwrt_use_https)
        is_same_host = (ow_host == settings.openwrt_host and r_type == (settings.router_type or "keenetic"))
        test_backend = OpenWrtBackend(host=ow_host, port=ow_port, username=ow_user, password=ow_pwd, use_https=ow_https)
        try:
            conn_ok = await test_backend.connect()
            if conn_ok:
                sys_info = await test_backend.get_system_info()
                settings.router_type = "openwrt"
                settings.openwrt_host = ow_host
                settings.openwrt_port = ow_port
                settings.openwrt_username = ow_user
                settings.openwrt_password = ow_pwd
                settings.openwrt_use_https = ow_https
                await db.save_setting("router_type", "openwrt")
                await db.save_setting("openwrt_host", ow_host)
                await db.save_setting("openwrt_port", str(ow_port))
                await db.save_setting("openwrt_username", ow_user)
                save_env_openwrt_credentials(ow_host, ow_user, ow_pwd, ow_port, ow_https)
                from keenguard.core.routers import router_manager
                router_manager.reset_backend()
                await router_health.update_status(connected=True, model=sys_info.model, version=sys_info.firmware_version)
                create_tracked_task(do_keenetic_poll())
                return {"status": "ok", "message": "Подключение к OpenWrt успешно", "model": sys_info.model, "version": sys_info.firmware_version}
            else:
                if is_same_host:
                    await router_health.update_status(connected=False, error="Неверный логин/пароль или OpenWrt ubus недоступен")
                return {"status": "error", "message": "Ошибка авторизации в OpenWrt /ubus"}
        except (httpx.HTTPError, ConnectionError, TimeoutError, OSError, ValueError, KeyError, TypeError) as e:
            if is_same_host:
                await router_health.update_status(connected=False, error=str(e))
            return {"status": "error", "message": f"Сетевая ошибка OpenWrt: {e}"}
        finally:
            await test_backend.aclose()
    else:
        r_host = req.router_host or settings.router_host
        r_user = req.router_user or settings.router_user
        supplied_pwd = req.router_password.strip() if (req.router_password and req.router_password.strip()) else None
        if not supplied_pwd and r_host != settings.router_host:
            # Never replay the stored router password to a host the caller just made up.
            return {"status": "error", "message": "Для нового адреса роутера укажите пароль: сохранённый пароль не отправляется на другой хост"}
        pwd = supplied_pwd if supplied_pwd else (keenetic_client.password or settings.router_password)
        is_same_host = (r_host == settings.router_host and r_type == (settings.router_type or "keenetic"))
        res = await keenetic_client.authenticate(
            host=r_host,
            user=r_user,
            password=pwd
        )
        if res.get("status") == "ok":
            settings.router_type = "keenetic"
            settings.router_host = r_host
            settings.router_user = r_user
            await db.save_setting("router_type", "keenetic")
            await db.save_setting("router_host", r_host)
            await db.save_setting("router_user", r_user)
            if pwd:
                settings.router_password = pwd
                keenetic_client.password = pwd
                save_env_router_credentials(r_host, r_user, pwd, settings.router_port)
            from keenguard.core.routers import router_manager
            router_manager.reset_backend()
            await router_health.update_status(connected=True, model=res.get("model"), version=res.get("version"))
            create_tracked_task(do_keenetic_poll())
        else:
            if is_same_host:
                await router_health.update_status(connected=False, error=res.get("message"))
        return res


@router.post("/api/settings")
async def save_app_settings(s: SettingsUpdate, request: Request):
    await _require_password_for_weakening(
        request,
        s.current_password,
        new_host=s.web_host,
        new_auth_mode=s.web_auth_enabled,
        new_exempt_localhost=s.web_auth_exempt_localhost,
    )
    _require_token_for_telegram_endpoint_change(s)

    db = get_db()
    keenetic_client = get_keenetic_client()
    sniffer = get_sniffer()
    router_health = get_router_health()

    router_creds_changed = False
    if s.router_host is not None and s.router_host.strip():
        new_host = s.router_host.strip()
        if new_host != settings.router_host:
            settings.router_host = new_host
            await db.save_setting("router_host", new_host)
            keenetic_client.host = new_host
            router_creds_changed = True

    if s.router_user is not None and s.router_user.strip():
        new_user = s.router_user.strip()
        if new_user != settings.router_user:
            settings.router_user = new_user
            await db.save_setting("router_user", new_user)
            keenetic_client.user = new_user
            router_creds_changed = True

    if s.router_password is not None and s.router_password.strip():
        new_pwd = s.router_password.strip()
        if not new_pwd.startswith("••") and new_pwd != settings.router_password:
            settings.router_password = new_pwd
            keenetic_client.password = new_pwd
            router_creds_changed = True

    if router_creds_changed:
        save_env_router_credentials(settings.router_host, settings.router_user, keenetic_client.password or "", settings.router_port)
        from keenguard.core.routers import router_manager
        router_manager.reset_backend()

    if s.router_type is not None and s.router_type.strip():
        new_rt = s.router_type.strip().lower()
        if new_rt in ("keenetic", "openwrt") and new_rt != settings.router_type:
            settings.router_type = new_rt
            await db.save_setting("router_type", new_rt)

    openwrt_creds_changed = False
    if s.openwrt_host is not None and s.openwrt_host.strip():
        new_oh = s.openwrt_host.strip()
        if new_oh != settings.openwrt_host:
            settings.openwrt_host = new_oh
            await db.save_setting("openwrt_host", new_oh)
            openwrt_creds_changed = True

    if s.openwrt_port is not None and s.openwrt_port != settings.openwrt_port:
        settings.openwrt_port = s.openwrt_port
        await db.save_setting("openwrt_port", str(s.openwrt_port))
        openwrt_creds_changed = True

    if s.openwrt_username is not None and s.openwrt_username.strip():
        new_ou = s.openwrt_username.strip()
        if new_ou != settings.openwrt_username:
            settings.openwrt_username = new_ou
            await db.save_setting("openwrt_username", new_ou)
            openwrt_creds_changed = True

    if s.openwrt_password is not None and s.openwrt_password.strip():
        new_op = s.openwrt_password.strip()
        if not new_op.startswith("••") and new_op != settings.openwrt_password:
            settings.openwrt_password = new_op
            openwrt_creds_changed = True

    if s.openwrt_use_https is not None and s.openwrt_use_https != settings.openwrt_use_https:
        settings.openwrt_use_https = s.openwrt_use_https
        await db.save_setting("openwrt_use_https", "true" if s.openwrt_use_https else "false")
        openwrt_creds_changed = True

    if openwrt_creds_changed:
        save_env_openwrt_credentials(settings.openwrt_host, settings.openwrt_username, settings.openwrt_password, settings.openwrt_port, settings.openwrt_use_https)
        from keenguard.core.routers import router_manager
        router_manager.reset_backend()

    if s.night_mode_start_hour is not None:
        settings.night_mode_start_hour = max(0, min(23, s.night_mode_start_hour))
        await db.save_setting("night_mode_start_hour", str(settings.night_mode_start_hour))
    if s.night_mode_end_hour is not None:
        settings.night_mode_end_hour = max(0, min(23, s.night_mode_end_hour))
        await db.save_setting("night_mode_end_hour", str(settings.night_mode_end_hour))
    if s.night_mode_auto_block_wan is not None:
        settings.night_mode_auto_block_wan = bool(s.night_mode_auto_block_wan)
        await db.save_setting("night_mode_auto_block_wan", "true" if settings.night_mode_auto_block_wan else "false")
    if s.night_mode_tv_inactivity_minutes is not None:
        settings.night_mode_tv_inactivity_minutes = max(1, min(120, s.night_mode_tv_inactivity_minutes))
        await db.save_setting("night_mode_tv_inactivity_minutes", str(settings.night_mode_tv_inactivity_minutes))
    if s.night_mode_notify_tv_never_slept is not None:
        settings.night_mode_notify_tv_never_slept = bool(s.night_mode_notify_tv_never_slept)
        settings.night_mode_notify_tv_active = settings.night_mode_notify_tv_never_slept
        await db.save_setting("night_mode_notify_tv_never_slept", "true" if settings.night_mode_notify_tv_never_slept else "false")
    elif s.night_mode_notify_tv_active is not None:
        settings.night_mode_notify_tv_active = bool(s.night_mode_notify_tv_active)
        settings.night_mode_notify_tv_never_slept = settings.night_mode_notify_tv_active
        await db.save_setting("night_mode_notify_tv_never_slept", "true" if settings.night_mode_notify_tv_active else "false")

    if s.tv_wake_pre_record_seconds is not None:
        settings.tv_wake_pre_record_seconds = max(5, min(300, s.tv_wake_pre_record_seconds))
        await db.save_setting("tv_wake_pre_record_seconds", str(settings.tv_wake_pre_record_seconds))
        sniffer.set_tracked_tvs(sniffer.tracked_tv_macs, pre_record_seconds=settings.tv_wake_pre_record_seconds)

    if s.tv_wake_post_record_seconds is not None:
        settings.tv_wake_post_record_seconds = max(0, min(600, s.tv_wake_post_record_seconds))
        await db.save_setting("tv_wake_post_record_seconds", str(settings.tv_wake_post_record_seconds))

    # Telegram settings
    telegram_changed = False
    if s.telegram_bot_token is not None:
        clean_token = s.telegram_bot_token.strip()
        if clean_token and not clean_token.startswith("••"):
            if settings.telegram_bot_token != clean_token:
                settings.telegram_bot_token = clean_token
                telegram_changed = True
    if s.telegram_chat_id is not None:
        clean_chat = s.telegram_chat_id.strip()
        if clean_chat:
            if settings.telegram_chat_id != clean_chat:
                settings.telegram_chat_id = clean_chat
                await db.save_setting("telegram_chat_id", clean_chat)
                telegram_changed = True
    if s.telegram_enabled is not None and s.telegram_enabled != settings.telegram_enabled:
        settings.telegram_enabled = s.telegram_enabled
        await db.save_setting("telegram_enabled", "true" if s.telegram_enabled else "false")
        telegram_changed = True
    if s.telegram_api_url is not None:
        clean_url = s.telegram_api_url.strip() or "https://api.telegram.org"
        if settings.telegram_api_url != clean_url:
            settings.telegram_api_url = clean_url
            await db.save_setting("telegram_api_url", clean_url)
            telegram_changed = True
    if s.telegram_proxy is not None:
        clean_proxy = s.telegram_proxy.strip() or None
        if clean_proxy and "••" in clean_proxy and settings.telegram_proxy:
            pass  # Do not overwrite with masked proxy
        elif settings.telegram_proxy != clean_proxy:
            settings.telegram_proxy = clean_proxy
            await db.save_setting("telegram_proxy", clean_proxy or "")
            telegram_changed = True

    if telegram_changed:
        save_env_telegram_settings(
            settings.telegram_bot_token,
            settings.telegram_chat_id,
            settings.telegram_enabled,
            settings.telegram_api_url,
            settings.telegram_proxy
        )
        from keenguard.core.notifier import telegram_bot_worker
        if settings.telegram_enabled and settings.telegram_bot_token and settings.telegram_chat_id:
            create_tracked_task(telegram_bot_worker.start())
        else:
            create_tracked_task(telegram_bot_worker.stop())

    # New Device Policy
    if s.new_device_policy_mode is not None:
        settings.new_device_policy_mode = s.new_device_policy_mode
        await db.save_setting("new_device_policy_mode", s.new_device_policy_mode)
    if s.new_device_category_policies is not None:
        settings.new_device_category_policies = s.new_device_category_policies
        await db.save_setting("new_device_category_policies", json.dumps(s.new_device_category_policies, ensure_ascii=False))
    if s.audit_auto_quarantine_suspicious is not None:
        settings.audit_auto_quarantine_suspicious = s.audit_auto_quarantine_suspicious
        await db.save_setting("audit_auto_quarantine_suspicious", "true" if s.audit_auto_quarantine_suspicious else "false")
    if s.new_device_action is not None:
        settings.new_device_action = s.new_device_action
        await db.save_setting("new_device_action", s.new_device_action)
    if s.new_device_quarantine_wan is not None:
        settings.new_device_quarantine_wan = s.new_device_quarantine_wan
        await db.save_setting("new_device_quarantine_wan", "true" if s.new_device_quarantine_wan else "false")
    if s.new_device_isolate_lan is not None:
        settings.new_device_isolate_lan = s.new_device_isolate_lan
        await db.save_setting("new_device_isolate_lan", "true" if s.new_device_isolate_lan else "false")
    if s.new_device_auto_audit is not None:
        settings.new_device_auto_audit = s.new_device_auto_audit
        await db.save_setting("new_device_auto_audit", "true" if s.new_device_auto_audit else "false")
    if s.new_device_audit_duration is not None:
        settings.new_device_audit_duration = max(10, min(86400, s.new_device_audit_duration))
        await db.save_setting("new_device_audit_duration", str(settings.new_device_audit_duration))

    # Security Digest
    if s.digest_enabled is not None:
        settings.digest_enabled = s.digest_enabled
        await db.save_setting("digest_enabled", "true" if s.digest_enabled else "false")
    if s.digest_schedule_hour is not None:
        settings.digest_schedule_hour = max(0, min(23, s.digest_schedule_hour))
        await db.save_setting("digest_schedule_hour", str(settings.digest_schedule_hour))
    if s.digest_condition is not None:
        settings.digest_condition = s.digest_condition
        await db.save_setting("digest_condition", s.digest_condition)

    # Scheduled Audits
    if s.scheduled_audit_enabled is not None:
        settings.scheduled_audit_enabled = s.scheduled_audit_enabled
        await db.save_setting("scheduled_audit_enabled", "true" if s.scheduled_audit_enabled else "false")
    if s.scheduled_audit_hour is not None:
        settings.scheduled_audit_hour = max(0, min(23, s.scheduled_audit_hour))
        await db.save_setting("scheduled_audit_hour", str(settings.scheduled_audit_hour))
    if s.scheduled_audit_scope is not None:
        settings.scheduled_audit_scope = s.scheduled_audit_scope
        await db.save_setting("scheduled_audit_scope", s.scheduled_audit_scope)
    if s.scheduled_audit_duration is not None:
        settings.scheduled_audit_duration = max(10, min(86400, s.scheduled_audit_duration))
        await db.save_setting("scheduled_audit_duration", str(settings.scheduled_audit_duration))

    # Network Security Modernization settings
    if s.tv_day_tracking_mode is not None:
        settings.tv_day_tracking_mode = s.tv_day_tracking_mode
        await db.save_setting("tv_day_tracking_mode", s.tv_day_tracking_mode)
    if s.tv_wake_trigger_ttl_seconds is not None:
        settings.tv_wake_trigger_ttl_seconds = max(5, min(3600, s.tv_wake_trigger_ttl_seconds))
        await db.save_setting("tv_wake_trigger_ttl_seconds", str(settings.tv_wake_trigger_ttl_seconds))
    if s.camera_notify_wan_stream is not None:
        settings.camera_notify_wan_stream = s.camera_notify_wan_stream
        await db.save_setting("camera_notify_wan_stream", "true" if s.camera_notify_wan_stream else "false")
    if s.camera_notify_lan_stream is not None:
        settings.camera_notify_lan_stream = s.camera_notify_lan_stream
        await db.save_setting("camera_notify_lan_stream", "true" if s.camera_notify_lan_stream else "false")
    if s.auto_quarantine_scope is not None:
        settings.auto_quarantine_scope = s.auto_quarantine_scope
        await db.save_setting("auto_quarantine_scope", s.auto_quarantine_scope)
    if s.mac_conflict_detection_enabled is not None:
        settings.mac_conflict_detection_enabled = s.mac_conflict_detection_enabled
        await db.save_setting("mac_conflict_detection_enabled", "true" if s.mac_conflict_detection_enabled else "false")
    if s.notification_dedup_window_seconds is not None:
        settings.notification_dedup_window_seconds = max(1, min(86400, s.notification_dedup_window_seconds))
        await db.save_setting("notification_dedup_window_seconds", str(settings.notification_dedup_window_seconds))
    if s.camera_upload_threshold_kbps is not None:
        settings.camera_upload_threshold_kbps = max(50.0, float(s.camera_upload_threshold_kbps))
        await db.save_setting("camera_upload_threshold_kbps", str(settings.camera_upload_threshold_kbps))
    if s.iot_payload_capture_enabled is not None:
        settings.iot_payload_capture_enabled = s.iot_payload_capture_enabled
        await db.save_setting("iot_payload_capture_enabled", "true" if s.iot_payload_capture_enabled else "false")
    if s.iot_payload_max_storage_gb is not None:
        settings.iot_payload_max_storage_gb = max(0.1, min(100.0, float(s.iot_payload_max_storage_gb)))
        await db.save_setting("iot_payload_max_storage_gb", str(settings.iot_payload_max_storage_gb))
    if s.iot_payload_retention_days is not None:
        settings.iot_payload_retention_days = max(1, min(365, int(s.iot_payload_retention_days)))
        await db.save_setting("iot_payload_retention_days", str(settings.iot_payload_retention_days))
        create_tracked_task(db.prune_iot_payloads())

    # Web UI access & authentication settings
    web_settings_changed = False
    if s.web_host is not None and s.web_host.strip():
        new_wh = s.web_host.strip()
        if new_wh in ("127.0.0.1", "0.0.0.0") and new_wh != settings.web_host:
            settings.web_host = new_wh
            await db.save_setting("web_host", new_wh)
            web_settings_changed = True
    if s.web_auth_enabled is not None:
        clean_mode = s.web_auth_enabled.strip().lower()
        if clean_mode in ("auto", "true", "false", "1", "0"):
            settings.web_auth_enabled = clean_mode
            await db.save_setting("web_auth_enabled", clean_mode)
            web_settings_changed = True
    if s.web_auth_exempt_localhost is not None:
        settings.web_auth_exempt_localhost = bool(s.web_auth_exempt_localhost)
        await db.save_setting("web_auth_exempt_localhost", "true" if settings.web_auth_exempt_localhost else "false")
        web_settings_changed = True
    if web_settings_changed:
        persist_web_auth_settings(
            web_host=settings.web_host,
            web_auth_enabled=settings.web_auth_enabled,
            web_auth_exempt_localhost=settings.web_auth_exempt_localhost,
        )

    # Sniffer Mode & CPU optimization
    if s.sniffer_mode is not None:
        smode = s.sniffer_mode.strip()
        if smode in ("conntrack_passive", "promiscuous_active"):
            settings.sniffer_mode = smode
            await db.save_setting("sniffer_mode", smode)
            if sniffer:
                sniffer.set_mode(smode)

    # Synchronize in-memory reactive config_service cache and notify subscribers
    try:
        from keenguard.core.config_service import config_service
        for field_name in s.model_dump(exclude_unset=True).keys():
            if hasattr(settings, field_name):
                val = getattr(settings, field_name)
                config_service._cache[field_name] = val
                config_service._notify(field_name, val)
    except (KeyError, TypeError, ValueError, AttributeError) as ex:
        logger.debug("Failed to sync config_service cache: %s", ex)

    if router_creds_changed:
        keenetic_client.base_url = f"{keenetic_client.schema}://{keenetic_client.host}:{keenetic_client.port}"
        auth_res = await keenetic_client.authenticate()
        if auth_res.get("status") == "ok":
            await router_health.update_status(connected=True, model=auth_res.get("model"), version=auth_res.get("version"))
            create_tracked_task(do_keenetic_poll())
        else:
            await router_health.update_status(connected=False, error=auth_res.get("message"))
        return {"status": "ok", "message": "Settings updated", "auth": auth_res}

    return {"status": "ok", "message": "Settings updated"}


class SnifferModeRequest(BaseModel):
    sniffer_mode: str


@router.get("/api/settings/sniffer_mode")
async def get_sniffer_mode_endpoint():
    """Returns current runtime sniffer mode ('conntrack_passive' or 'promiscuous_active') and engine status."""
    sniffer = get_sniffer()
    mode = getattr(settings, "sniffer_mode", "conntrack_passive")
    return {
        "status": "ok",
        "sniffer_mode": mode,
        "sniffer_status": sniffer.get_status() if sniffer else {}
    }


@router.post("/api/settings/sniffer_mode")
async def set_sniffer_mode_endpoint(req: SnifferModeRequest):
    """Updates sniffer mode in runtime and database, adapting CPU consumption and raw capture."""
    smode = req.sniffer_mode.strip()
    if smode not in ("conntrack_passive", "promiscuous_active"):
        raise HTTPException(status_code=400, detail="Invalid sniffer mode. Must be 'conntrack_passive' or 'promiscuous_active'.")
    db = get_db()
    sniffer = get_sniffer()
    from keenguard.core.config_service import config_service
    await config_service.set("sniffer_mode", smode, persist_db=True, database=db)
    if sniffer:
        sniffer.set_mode(smode)
    return {
        "status": "ok",
        "sniffer_mode": smode,
        "sniffer_status": sniffer.get_status() if sniffer else {}
    }


@router.get("/api/settings/new_device_policy")
async def get_new_device_policy_endpoint():
    db = get_db()
    db_pol = await db.get_new_device_policies()
    pols = db_pol.get("policies") or db_pol.get("categories") or dict(settings.new_device_category_policies)
    return {
        "mode": db_pol.get("mode", "category"),
        "policies": pols,
        "categories": pols,
        "global_policy": {
            "quarantine_wan": settings.new_device_quarantine_wan,
            "isolate_lan": settings.new_device_isolate_lan,
            "auto_audit": settings.new_device_auto_audit,
            "audit_duration": settings.new_device_audit_duration
        },
        "global_quarantine_wan": settings.new_device_quarantine_wan,
        "global_isolate_lan": settings.new_device_isolate_lan,
        "global_auto_audit": settings.new_device_auto_audit,
        "global_audit_duration": settings.new_device_audit_duration,
        "audit_auto_quarantine_suspicious": getattr(settings, "audit_auto_quarantine_suspicious", True)
    }


@router.post("/api/settings/new_device_policy")
async def save_new_device_policy_endpoint(req: NewDevicePolicyUpdateRequest):
    db = get_db()
    if req.mode in ("global", "category"):
        settings.new_device_policy_mode = req.mode
        await db.save_setting("new_device_policy_mode", req.mode)

    cats = req.categories or req.policies
    if cats:
        settings.new_device_category_policies = cats
        await db.save_new_device_policies(settings.new_device_policy_mode, cats)

    if req.global_policy:
        if "quarantine_wan" in req.global_policy:
            settings.new_device_quarantine_wan = req.global_policy["quarantine_wan"]
            await db.save_setting("new_device_quarantine_wan", "true" if settings.new_device_quarantine_wan else "false")
        if "isolate_lan" in req.global_policy:
            settings.new_device_isolate_lan = req.global_policy["isolate_lan"]
            await db.save_setting("new_device_isolate_lan", "true" if settings.new_device_isolate_lan else "false")
        if "auto_audit" in req.global_policy:
            settings.new_device_auto_audit = req.global_policy["auto_audit"]
            await db.save_setting("new_device_auto_audit", "true" if settings.new_device_auto_audit else "false")
        if "audit_duration" in req.global_policy:
            settings.new_device_audit_duration = req.global_policy["audit_duration"]
            await db.save_setting("new_device_audit_duration", str(settings.new_device_audit_duration))

    if req.global_quarantine_wan is not None:
        settings.new_device_quarantine_wan = req.global_quarantine_wan
        await db.save_setting("new_device_quarantine_wan", "true" if req.global_quarantine_wan else "false")

    if req.global_isolate_lan is not None:
        settings.new_device_isolate_lan = req.global_isolate_lan
        await db.save_setting("new_device_isolate_lan", "true" if req.global_isolate_lan else "false")

    if req.global_auto_audit is not None:
        settings.new_device_auto_audit = req.global_auto_audit
        await db.save_setting("new_device_auto_audit", "true" if req.global_auto_audit else "false")

    if req.global_audit_duration is not None:
        settings.new_device_audit_duration = req.global_audit_duration
        await db.save_setting("new_device_audit_duration", str(req.global_audit_duration))

    if req.audit_auto_quarantine_suspicious is not None:
        settings.audit_auto_quarantine_suspicious = req.audit_auto_quarantine_suspicious
        await db.save_setting("audit_auto_quarantine_suspicious", "true" if req.audit_auto_quarantine_suspicious else "false")

    return {"status": "ok", "message": "Политика для новых устройств успешно обновлена"}


@router.post("/api/telegram/test")
async def test_telegram_connection(req: TelegramTestRequest):
    from urllib.parse import urlparse

    raw_api = (req.api_url.strip() if req.api_url else (settings.telegram_api_url or "https://api.telegram.org")).strip()
    parsed_api = urlparse(raw_api)
    if parsed_api.scheme.lower() not in ("http", "https"):
        raise HTTPException(status_code=400, detail="Недопустимая схема Telegram API URL. Разрешены только http:// и https://")

    saved_proxy = (settings.telegram_proxy or "").strip() or None
    masked_saved_proxy = _mask_proxy_url(settings.telegram_proxy) if settings.telegram_proxy else None
    raw_proxy = (req.proxy.strip() if req.proxy else None)

    if raw_proxy and ((masked_saved_proxy and raw_proxy == masked_saved_proxy) or "••••" in raw_proxy):
        cur_proxy = saved_proxy
        proxy_changed = False
    else:
        cur_proxy = raw_proxy
        proxy_changed = (req.proxy is not None and cur_proxy != saved_proxy)

    if cur_proxy:
        parsed_proxy = urlparse(cur_proxy)
        if parsed_proxy.scheme.lower() not in ("http", "https", "socks5", "socks5h"):
            raise HTTPException(status_code=400, detail="Недопустимая схема прокси. Разрешены только http, https, socks5, socks5h")

    saved_api = (settings.telegram_api_url or "https://api.telegram.org").strip().rstrip("/")
    cur_api = raw_api.rstrip("/")
    api_url_changed = (req.api_url is not None and cur_api != saved_api)

    raw_token = (req.token.strip() if req.token else None)
    if raw_token and raw_token.startswith("••"):
        raw_token = None

    if api_url_changed or proxy_changed:
        if not raw_token:
            raise HTTPException(
                status_code=400,
                detail="При изменении api_url или proxy необходимо явно указать token в теле запроса"
            )
        token = raw_token
    else:
        token = raw_token or (settings.telegram_bot_token or "").strip()

    if not token:
        raise HTTPException(status_code=400, detail="Токен Telegram бота не указан")

    chat_id = (req.chat_id or settings.telegram_chat_id or "").strip()
    res = await notifier.send_test_message(token=token, chat_id=chat_id, api_url=cur_api, proxy=cur_proxy)
    return res


@router.get("/api/settings/iot_storage")
async def get_iot_storage_settings():
    """Returns current IoT payload storage configuration and disk usage."""
    db = get_db()
    stats = await db.get_iot_storage_stats()
    cfg = {
        "capture_enabled": settings.iot_payload_capture_enabled,
        "max_storage_gb": settings.iot_payload_max_storage_gb,
        "retention_days": settings.iot_payload_retention_days
    }
    return {"status": "ok", "config": cfg, "storage_stats": stats, **stats}


@router.post("/api/settings/iot_storage")
async def save_iot_storage_settings(body: Dict[str, Any] = Body(...)):
    """Updates storage limits (GB), retention days, and capture status."""
    db = get_db()
    if "max_storage_gb" in body and body["max_storage_gb"] is not None:
        try:
            val_gb = max(0.1, min(100.0, float(body["max_storage_gb"])))
            settings.iot_payload_max_storage_gb = val_gb
            await db.save_setting("iot_payload_max_storage_gb", str(settings.iot_payload_max_storage_gb))
        except (ValueError, TypeError) as e:
            logger.warning("Invalid max_storage_gb value %r: %s", body.get("max_storage_gb"), e)
    if "retention_days" in body and body["retention_days"] is not None:
        try:
            val_days = max(1, min(365, int(body["retention_days"])))
            settings.iot_payload_retention_days = val_days
            await db.save_setting("iot_payload_retention_days", str(settings.iot_payload_retention_days))
        except (ValueError, TypeError) as e:
            logger.warning("Invalid retention_days value %r: %s", body.get("retention_days"), e)
    if "capture_enabled" in body and body["capture_enabled"] is not None:
        settings.iot_payload_capture_enabled = bool(body["capture_enabled"])
        await db.save_setting("iot_payload_capture_enabled", "true" if settings.iot_payload_capture_enabled else "false")

    try:
        from keenguard.core.config_service import config_service
        for key in ("iot_payload_max_storage_gb", "iot_payload_retention_days", "iot_payload_capture_enabled"):
            val = getattr(settings, key)
            config_service._cache[key] = val
            config_service._notify(key, val)
    except (KeyError, TypeError, ValueError, AttributeError) as ex:
        logger.debug("Failed to sync config_service cache for iot storage: %s", ex)

    await db.prune_iot_payloads()
    stats = await db.get_iot_storage_stats()
    cfg = {
        "capture_enabled": settings.iot_payload_capture_enabled,
        "max_storage_gb": settings.iot_payload_max_storage_gb,
        "retention_days": settings.iot_payload_retention_days
    }
    return {"status": "ok", "config": cfg, "storage_stats": stats, "message": "Настройки хранилища сохранены", **stats}


@router.get("/api/settings/network_access")
async def get_network_access_settings():
    """Returns current web interface bind host, port, authentication mode, and protection status."""
    return {
        "status": "ok",
        "web_host": settings.web_host,
        "web_port": settings.web_port,
        "web_auth_enabled": settings.web_auth_enabled,
        "web_auth_exempt_localhost": settings.web_auth_exempt_localhost,
        "has_web_password": bool(settings.web_password_hash or settings.web_password),
        "is_lan_exposed": settings.web_host not in ("127.0.0.1", "localhost", "::1"),
        "auth_required": is_auth_required(),
    }


@router.post("/api/settings/network_access")
async def update_network_access_settings(req: NetworkAccessUpdateRequest, request: Request):
    """Updates network binding interface, authentication policy, and administrator password."""
    await _require_password_for_weakening(
        request,
        req.current_password or req.old_password,
        new_host=req.web_host,
        new_auth_mode=req.web_auth_enabled,
        new_exempt_localhost=req.web_auth_exempt_localhost,
    )
    db = get_db()
    host_changed = False
    if req.web_host is not None and req.web_host.strip():
        new_wh = req.web_host.strip()
        if new_wh in ("127.0.0.1", "0.0.0.0"):
            if new_wh != settings.web_host:
                host_changed = True
                settings.web_host = new_wh
                await db.save_setting("web_host", new_wh)

    if req.web_auth_enabled is not None:
        clean_mode = req.web_auth_enabled.strip().lower()
        if clean_mode in ("auto", "true", "false", "1", "0"):
            settings.web_auth_enabled = clean_mode
            await db.save_setting("web_auth_enabled", clean_mode)

    if req.web_auth_exempt_localhost is not None:
        settings.web_auth_exempt_localhost = bool(req.web_auth_exempt_localhost)
        await db.save_setting("web_auth_exempt_localhost", "true" if settings.web_auth_exempt_localhost else "false")

    if req.new_password is not None and req.new_password.strip():
        target_hash = settings.web_password_hash
        target_plain = settings.web_password
        if target_hash or target_plain:
            old_pw = req.old_password or ""
            valid_old = False
            if target_hash:
                valid_old = verify_password(old_pw, target_hash)
            elif target_plain:
                valid_old = verify_password(old_pw, target_plain)
            if not valid_old:
                raise HTTPException(status_code=400, detail="Неверный старый пароль")

        new_pw = req.new_password.strip()
        if len(new_pw) < 6:
            raise HTTPException(status_code=400, detail="Пароль должен содержать не менее 6 символов")

        new_hash = hash_password(new_pw)
        settings.web_password_hash = new_hash
        settings.web_password = ""
        await db.save_setting("web_password_hash", new_hash)
        persist_web_auth_settings(web_password_hash=new_hash, clear_web_password=True)

        current_token = get_current_session_token(request)
        revoke_all_sessions(except_token=current_token)

        try:
            from keenguard.core.config_service import config_service
            config_service._cache["web_password_hash"] = new_hash
            config_service._cache["web_password"] = ""
        except Exception as ex:
            logger.debug("Failed to sync config_service cache for password: %s", ex)

    persist_web_auth_settings(
        web_host=settings.web_host,
        web_auth_enabled=settings.web_auth_enabled,
        web_auth_exempt_localhost=settings.web_auth_exempt_localhost,
    )

    # Sync config service
    try:
        from keenguard.core.config_service import config_service
        config_service._cache["web_host"] = settings.web_host
        config_service._cache["web_auth_enabled"] = settings.web_auth_enabled
        config_service._cache["web_auth_exempt_localhost"] = settings.web_auth_exempt_localhost
    except (KeyError, TypeError, ValueError, AttributeError) as ex:
        logger.debug("Failed to sync config_service for web auth: %s", ex)

    msg = "Настройки сетевого доступа сохранены."
    if host_changed:
        msg += f" Сетевой интерфейс изменен на {settings.web_host}. Для применения на сокете перезапустите приложение."

    return {
        "status": "ok",
        "message": msg,
        "requires_restart": host_changed,
        "web_host": settings.web_host,
        "web_port": settings.web_port,
        "web_auth_enabled": settings.web_auth_enabled,
        "web_auth_exempt_localhost": settings.web_auth_exempt_localhost,
        "has_web_password": bool(settings.web_password_hash or settings.web_password),
        "is_lan_exposed": settings.web_host not in ("127.0.0.1", "localhost", "::1"),
        "auth_required": is_auth_required(),
    }
