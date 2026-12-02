"""Web authentication, session management, and brute-force protection for KeenGuard."""
import hashlib
import hmac
import logging
import os
import secrets
import sys
import time
from typing import Dict, List, Optional, Tuple, Any, Union
from fastapi import Request

from keenguard.config import settings, persist_web_auth_settings, set_env_file_permissions, ENV_FILE

logger = logging.getLogger("keenguard.web.auth")

COOKIE_NAME = "keenguard_session"
DEFAULT_SESSION_LIFETIME = 30 * 86400  # 30 days

# In-memory session store: token -> expiry timestamp
_active_sessions: Dict[str, float] = {}

# Brute-force tracking: ip -> list of failure timestamps
_failed_attempts: Dict[str, List[float]] = {}
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION = 900  # 15 minutes
MAX_TRACKED_IPS = 1000


# OWASP (2023) guidance for PBKDF2-HMAC-SHA256. Older hashes (e.g. 100000) keep verifying
# and are transparently upgraded on the next successful login.
PBKDF2_ITERATIONS = 600_000
MAX_PBKDF2_ITERATIONS = 5_000_000  # sanity cap against a tampered .env burning CPU
_PBKDF2_PREFIX = "pbkdf2:sha256:"


def hash_password(password: str, salt: Optional[str] = None, iterations: Optional[int] = None) -> str:
    """Hashes a password using PBKDF2-HMAC-SHA256 (PBKDF2_ITERATIONS by default)."""
    iters = iterations or PBKDF2_ITERATIONS
    if not salt:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iters,
    )
    return f"{_PBKDF2_PREFIX}{iters}${salt}${dk.hex()}"


def password_hash_needs_upgrade(stored_hash: str) -> bool:
    """True when a stored PBKDF2 hash uses fewer iterations than the current standard."""
    if not stored_hash or not stored_hash.startswith(_PBKDF2_PREFIX):
        return False
    try:
        return int(stored_hash.split("$")[0].rsplit(":", 1)[1]) < PBKDF2_ITERATIONS
    except (ValueError, IndexError):
        return False


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifies password against stored PBKDF2 hash or plaintext fallback."""
    if not stored_hash or not password:
        return False
    if stored_hash.startswith("pbkdf2:sha256:"):
        try:
            parts = stored_hash.split("$")
            if len(parts) != 3:
                return False
            try:
                iterations = int(parts[0].rsplit(":", 1)[1])
            except (ValueError, IndexError):
                return False
            if not (1 <= iterations <= MAX_PBKDF2_ITERATIONS):
                return False
            salt = parts[1]
            target_hash = parts[2]
            computed = hash_password(password, salt=salt, iterations=iterations).split("$")[2]
            return hmac.compare_digest(computed, target_hash)
        except Exception as e:
            logger.warning("Error verifying password hash: %s", e)
            return False
    # Plaintext fallback for convenience
    return hmac.compare_digest(password, stored_hash)


def is_auth_required() -> bool:
    """Determines whether authentication is required based on settings and bind host."""
    mode = (settings.web_auth_enabled or "auto").lower()
    if mode in ("false", "0", "no", "off"):
        return False
    if mode in ("true", "1", "yes", "on"):
        return True
    # "auto" mode: auth is required if server is exposed to LAN (not purely 127.0.0.1)
    # or if a password has been explicitly configured
    has_password = bool(settings.web_password_hash or settings.web_password)
    is_exposed = settings.web_host not in ("127.0.0.1", "localhost", "::1")
    return is_exposed or has_password


def is_localhost_ip(ip: str) -> bool:
    """Checks if client IP is a local loopback address."""
    clean_ip = (ip or "").strip().lower()
    return clean_ip in ("127.0.0.1", "::1", "localhost")


_LAN_ONLY_SUFFIXES = (".local", ".lan", ".home.arpa", ".localdomain")


def is_trusted_host_header(host_header: Optional[str]) -> bool:
    """DNS-rebinding guard: validates the HTTP Host header.

    Accepted: IP literals (cannot be rebound), localhost, dot-less LAN names,
    reserved LAN-only suffixes, and names listed in settings.trusted_hosts
    (exact match, or '*.example.com' / '.example.com' for subdomains).
    Anything else is a public DNS name an attacker could point at 127.0.0.1.
    """
    import ipaddress
    from urllib.parse import urlsplit

    raw = (host_header or "").strip().lower()
    if not raw:
        return True  # browsers always send Host; HTTP/1.0 clients cannot be rebound
    try:
        hostname = urlsplit("//" + raw).hostname
    except ValueError:
        return False
    if not hostname:
        return False
    hostname = hostname.rstrip(".")
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass
    if hostname in ("localhost", "testserver") or "." not in hostname:
        return True
    if hostname.endswith(_LAN_ONLY_SUFFIXES):
        return True
    for entry in getattr(settings, "trusted_hosts", []) or []:
        e = entry.strip().lower()
        if e.startswith("*."):
            e = e[1:]
        if e.startswith("."):
            if hostname.endswith(e) or hostname == e[1:]:
                return True
        elif hostname == e:
            return True
    return False


def get_client_ip(request: Any) -> str:
    """Extracts client IP address safely from FastAPI request or WebSocket.
    Only trusts X-Forwarded-For / X-Real-IP if peer host is in settings.trusted_proxies.
    Traverses X-Forwarded-For right-to-left to return first untrusted client IP.
    """
    client = getattr(request, "client", None)
    if not client or not getattr(client, "host", None):
        return ""
    peer_ip = client.host.strip()
    if not peer_ip:
        return ""

    trusted = getattr(settings, "trusted_proxies", []) or []
    trusted_set = set(trusted)
    if peer_ip in trusted_set:
        headers = getattr(request, "headers", {})
        forwarded = headers.get("x-forwarded-for")
        if forwarded:
            parts = [p.strip() for p in forwarded.split(",") if p.strip()]
            for ip_candidate in reversed(parts):
                if ip_candidate not in trusted_set:
                    return ip_candidate
            if parts:
                return parts[0]
        real_ip = headers.get("x-real-ip")
        if real_ip and real_ip.strip():
            return real_ip.strip()

    return peer_ip


# --- Session Management ---

def create_session() -> str:
    """Generates a secure cryptographically random session token and stores it."""
    clean_expired_sessions()
    token = secrets.token_urlsafe(32)
    _active_sessions[token] = time.time() + DEFAULT_SESSION_LIFETIME
    return token


def validate_session(token: Optional[str]) -> bool:
    """Validates if session token is active and not expired."""
    if not token:
        return False
    expiry = _active_sessions.get(token)
    if expiry is None:
        return False
    if time.time() > expiry:
        _active_sessions.pop(token, None)
        return False
    return True


def revoke_session(token: Optional[str]) -> None:
    """Revokes a session token upon logout."""
    if token:
        _active_sessions.pop(token, None)


def revoke_all_sessions(except_token: Optional[str] = None) -> None:
    """Revokes all active sessions to invalidate stale logins, optionally keeping the caller's token."""
    global _active_sessions
    if except_token and except_token in _active_sessions:
        current_exp = _active_sessions[except_token]
        _active_sessions.clear()
        _active_sessions[except_token] = current_exp
    else:
        _active_sessions.clear()


def clean_expired_sessions() -> None:
    """Removes expired tokens to prevent memory growth."""
    now = time.time()
    expired = [t for t, exp in _active_sessions.items() if exp < now]
    for t in expired:
        _active_sessions.pop(t, None)


# --- Brute-force Guard ---

class BruteForceGuard:
    """Tracks failed login attempts per client IP and locks out attackers."""

    @classmethod
    def is_locked(cls, ip: str) -> Tuple[bool, int]:
        """Returns (is_locked, remaining_seconds)."""
        cls._prune(ip)
        if len(_failed_attempts) >= MAX_TRACKED_IPS:
            cls._prune_all()
        attempts = _failed_attempts.get(ip, [])
        if len(attempts) >= MAX_FAILED_ATTEMPTS:
            elapsed = time.time() - attempts[-1]
            if elapsed < LOCKOUT_DURATION:
                return True, int(LOCKOUT_DURATION - elapsed)
        return False, 0

    @classmethod
    def record_failure(cls, ip: str) -> int:
        """Records a failed attempt for IP and returns remaining attempts allowed."""
        now = time.time()
        cls._prune(ip)
        if len(_failed_attempts) >= MAX_TRACKED_IPS:
            cls._prune_all()
        if ip not in _failed_attempts:
            _failed_attempts[ip] = []
        _failed_attempts[ip].append(now)
        remaining = max(0, MAX_FAILED_ATTEMPTS - len(_failed_attempts[ip]))
        if len(_failed_attempts[ip]) >= MAX_FAILED_ATTEMPTS:
            cls._notify_lockout(ip)
        return remaining

    @classmethod
    def record_success(cls, ip: str) -> None:
        """Resets failed attempt counters for IP on successful authentication."""
        _failed_attempts.pop(ip, None)

    @classmethod
    def _prune(cls, ip: str) -> None:
        now = time.time()
        attempts = _failed_attempts.get(ip, [])
        valid = [t for t in attempts if now - t < LOCKOUT_DURATION]
        if valid:
            _failed_attempts[ip] = valid
        else:
            _failed_attempts.pop(ip, None)

    @classmethod
    def _prune_all(cls) -> None:
        """Prunes expired attempts across all tracked IPs and enforces maximum size limit."""
        now = time.time()
        expired_ips = []
        for ip_addr, attempts in list(_failed_attempts.items()):
            valid = [t for t in attempts if now - t < LOCKOUT_DURATION]
            if valid:
                _failed_attempts[ip_addr] = valid
            else:
                expired_ips.append(ip_addr)
        for ip_addr in expired_ips:
            _failed_attempts.pop(ip_addr, None)

        if len(_failed_attempts) >= MAX_TRACKED_IPS:
            excess = len(_failed_attempts) - MAX_TRACKED_IPS + 1
            sorted_ips = sorted(
                _failed_attempts.keys(),
                key=lambda k: max(_failed_attempts[k]) if _failed_attempts[k] else 0.0
            )[:excess]
            for k in sorted_ips:
                _failed_attempts.pop(k, None)

    @classmethod
    def _notify_lockout(cls, ip: str) -> None:
        logger.warning("Brute-force lockout triggered for IP: %s", ip)
        try:
            from keenguard.core.notifier import telegram_notifier
            from keenguard.db.models import SecurityEvent
            from keenguard.core.enums import EventType, Severity
            from keenguard.web.ws import create_tracked_task

            evt = SecurityEvent(
                event_type=EventType.POLICY_VIOLATION,
                severity=Severity.WARNING,
                description=f"Несанкционированные попытки входа в веб-интерфейс с IP: {ip}. Доступ временно заблокирован на 15 минут.",
                source_ip=ip,
            )
            create_tracked_task(telegram_notifier.send_alert(evt))
        except Exception as e:
            logger.debug("Could not dispatch brute-force alert: %s", e)


# --- Startup Initializer ---

def ensure_initial_credentials() -> Optional[str]:
    """
    If authentication is required and no password has been configured yet,
    generates a secure 8-character passcode and persists it to .env.
    Returns generated password if one was created, else None.
    """
    if not is_auth_required():
        return None

    current_hash = settings.web_password_hash
    current_plain = settings.web_password
    if current_hash or current_plain:
        return None

    alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    generated = "".join(secrets.choice(alphabet) for _ in range(8))
    new_hash = hash_password(generated)
    settings.web_password_hash = new_hash
    persist_web_auth_settings(web_password_hash=new_hash)
    set_env_file_permissions(ENV_FILE)

    logger.info("Generated initial Web UI credentials. Credentials saved to .env (hash only)")
    if sys.stdout and sys.stdout.isatty():
        print(f"\n[KeenGuard] Initial Web UI password generated: {generated}\n[KeenGuard] Saved to: {ENV_FILE}\n", flush=True)

    return generated
