from __future__ import annotations

import ipaddress
import math
import os
import secrets
import sqlite3
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from .sqlite_utils import connect_sqlite


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    data_dir: Path
    simulator_interval: float
    simulator_enabled: bool
    allow_remote: bool
    allow_private_lan_http: bool
    mesh_sync_enabled: bool
    mesh_sync_interval: float
    trusted_proxies: tuple[str, ...]
    max_request_body_bytes: int
    max_query_bytes: int
    max_header_bytes: int
    rate_limit_per_minute: int
    rate_limit_burst: int
    max_concurrent_requests: int

    @classmethod
    def load(cls) -> "Settings":
        data_dir_raw = os.getenv("NODO_DATA_DIR", "").strip()
        data_dir = Path(data_dir_raw).expanduser() if data_dir_raw else default_data_dir()
        if not data_dir.is_absolute():
            data_dir = (Path.cwd() / data_dir).resolve()
        host = os.getenv("NODO_HOST", "127.0.0.1").strip() or "127.0.0.1"

        def integer_setting(name: str, default: str) -> int:
            try:
                return int(os.getenv(name, default))
            except ValueError as exc:
                raise ValueError(f"{name} must be an integer.") from exc

        def float_setting(name: str, default: str) -> float:
            try:
                return float(os.getenv(name, default))
            except ValueError as exc:
                raise ValueError(f"{name} must be a decimal number.") from exc

        port = integer_setting("NODO_PORT", "8765")
        interval = float_setting("NODO_SIMULATOR_INTERVAL", "5")
        mesh_interval = float_setting("NODO_MESH_SYNC_INTERVAL_SECONDS", "30")
        max_body = integer_setting("NODO_MAX_REQUEST_BODY_BYTES", str(12 * 1024 * 1024))
        max_query = integer_setting("NODO_MAX_QUERY_BYTES", "4096")
        max_headers = integer_setting("NODO_MAX_HEADER_BYTES", str(16 * 1024))
        rate_limit = integer_setting("NODO_RATE_LIMIT_PER_MINUTE", "120")
        rate_burst = integer_setting("NODO_RATE_LIMIT_BURST", "100")
        max_concurrent = integer_setting("NODO_MAX_CONCURRENT_REQUESTS", "200")
        if not 1 <= port <= 65535:
            raise ValueError("NODO_PORT must be between 1 and 65535.")
        if not math.isfinite(interval) or interval <= 0 or interval > 3600:
            raise ValueError("NODO_SIMULATOR_INTERVAL must be a finite number between 0 and 3600 seconds.")
        if not math.isfinite(mesh_interval) or mesh_interval < 5 or mesh_interval > 3600:
            raise ValueError("NODO_MESH_SYNC_INTERVAL_SECONDS must be a finite number between 5 and 3600 seconds.")
        if not 64 * 1024 <= max_body <= 64 * 1024 * 1024:
            raise ValueError("NODO_MAX_REQUEST_BODY_BYTES must be between 64 KiB and 64 MiB.")
        if not 256 <= max_query <= 32 * 1024:
            raise ValueError("NODO_MAX_QUERY_BYTES must be between 256 and 32768 bytes.")
        if not 1024 <= max_headers <= 64 * 1024:
            raise ValueError("NODO_MAX_HEADER_BYTES must be between 1024 and 65536 bytes.")
        if not 10 <= rate_limit <= 10000 or not 5 <= rate_burst <= 1000:
            raise ValueError("NODO_RATE_LIMIT_PER_MINUTE or NODO_RATE_LIMIT_BURST is outside its safe range.")
        if not 10 <= max_concurrent <= 2000:
            raise ValueError("NODO_MAX_CONCURRENT_REQUESTS must be between 10 and 2000.")
        proxy_raw = os.getenv("NODO_TRUSTED_PROXIES", "127.0.0.1/32,::1/128")
        trusted_proxies: list[str] = []
        for value in proxy_raw.split(","):
            item = value.strip()
            if not item:
                continue
            try:
                trusted_proxies.append(str(ipaddress.ip_network(item, strict=False)))
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR in NODO_TRUSTED_PROXIES: {item}") from exc
        if len(trusted_proxies) > 64:
            raise ValueError("NODO_TRUSTED_PROXIES accepts at most 64 CIDR entries.")
        public_mode_raw = os.getenv("NODO_PUBLIC_MODE", "0").strip().lower()
        if public_mode_raw not in {"1", "true", "yes", "0", "false", "no", "off", "on", ""}:
            raise ValueError("NODO_PUBLIC_MODE must be true/false, yes/no, or 1/0.")
        public_mode = public_mode_raw in {"1", "true", "yes", "on"}
        if public_mode and (
            not trusted_proxies
            or not all(ipaddress.ip_network(value, strict=False).is_loopback for value in trusted_proxies)
        ):
            raise ValueError(
                "NODO_PUBLIC_MODE requires NODO_TRUSTED_PROXIES to contain only loopback CIDR ranges; "
                "use 127.0.0.1/32,::1/128 for the local Cloudflare Tunnel origin."
            )
        allow_remote_raw = os.getenv("NODO_ALLOW_REMOTE", "false").strip().lower()
        if allow_remote_raw not in {"1", "true", "yes", "0", "false", "no"}:
            raise ValueError("NODO_ALLOW_REMOTE must be true/false, yes/no, or 1/0.")
        lan_http_raw = os.getenv("NODO_ALLOW_PRIVATE_LAN_HTTP", "false").strip().lower()
        if lan_http_raw not in {"1", "true", "yes", "0", "false", "no"}:
            raise ValueError("NODO_ALLOW_PRIVATE_LAN_HTTP must be true/false, yes/no, or 1/0.")
        allow_remote = allow_remote_raw in {"1", "true", "yes"}
        allow_private_lan_http = lan_http_raw in {"1", "true", "yes"}
        simulator_raw = os.getenv("NODO_SIMULATOR_ENABLED")
        if simulator_raw is None:
            # Demo telemetry stays on for local-first installs and is disabled
            # by default as soon as the instance accepts remote clients.
            simulator_enabled = not allow_remote
        else:
            simulator_value = simulator_raw.strip().lower()
            if simulator_value not in {"1", "true", "yes", "0", "false", "no", "off", "on"}:
                raise ValueError("NODO_SIMULATOR_ENABLED must be true/false, yes/no, or 1/0.")
            simulator_enabled = simulator_value in {"1", "true", "yes", "on"}
        if allow_private_lan_http and (not allow_remote or host in {"127.0.0.1", "localhost", "::1"}):
            raise ValueError("NODO_ALLOW_PRIVATE_LAN_HTTP requires NODO_ALLOW_REMOTE=true and a non-loopback NODO_HOST.")
        sync_enabled_raw = os.getenv("NODO_MESH_SYNC_ENABLED", "false").strip().lower()
        if sync_enabled_raw not in {"1", "true", "yes", "0", "false", "no"}:
            raise ValueError("NODO_MESH_SYNC_ENABLED must be true/false, yes/no, or 1/0.")
        secure_private_directory(data_dir)
        return cls(
            host=host,
            port=port,
            data_dir=data_dir,
            simulator_interval=max(1.0, interval),
            simulator_enabled=simulator_enabled,
            allow_remote=allow_remote,
            allow_private_lan_http=allow_private_lan_http,
            mesh_sync_enabled=sync_enabled_raw in {"1", "true", "yes"},
            mesh_sync_interval=mesh_interval,
            trusted_proxies=tuple(trusted_proxies),
            max_request_body_bytes=max_body,
            max_query_bytes=max_query,
            max_header_bytes=max_headers,
            rate_limit_per_minute=rate_limit,
            rate_limit_burst=rate_burst,
            max_concurrent_requests=max_concurrent,
        )


def private_home_dir() -> Path:
    """Return the configured NODO private state root (portable mode uses .nodo-private)."""
    configured = os.getenv("NODO_HOME_DIR", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    home = Path.home()
    if os.name == "nt":
        base = os.getenv("LOCALAPPDATA") or os.getenv("APPDATA") or str(home / "AppData" / "Local")
    elif os.sys.platform == "darwin":
        base = str(home / "Library" / "Application Support")
    else:
        base = os.getenv("XDG_DATA_HOME") or str(home / ".local" / "share")
    return (Path(base).expanduser() / "NODO Edge").resolve()


def default_data_dir() -> Path:
    return private_home_dir() / "data"


def default_projects_dir() -> Path:
    return private_home_dir() / "projects"


def tool_environment(**extra: str) -> dict[str, str]:
    """Minimal environment for an external program: no secrets, but able to start.

    On Windows a program without SystemRoot cannot reach the system random
    generator, and Node aborts before reading the file it has to check.
    """
    needed = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT") if os.name == "nt" else ("PATH",)
    return {**{name: os.environ[name] for name in needed if name in os.environ}, **extra}


def _windows_account() -> str:
    """DOMAIN\\user for icacls, also when a service starts without USERNAME."""
    username = os.getenv("USERNAME")
    if not username:
        import ctypes

        buffer = ctypes.create_unicode_buffer(257)
        if not ctypes.windll.advapi32.GetUserNameW(buffer, ctypes.byref(ctypes.c_ulong(257))):  # type: ignore[attr-defined]
            raise RuntimeError("No se pudo identificar la cuenta de Windows que ejecuta NODO.")
        username = buffer.value
    domain = (os.getenv("USERDOMAIN") or "").strip()
    return f"{domain}\\{username}" if domain else username


def secure_private_directory(path: Path) -> None:
    """Create a private data directory; fail closed when Windows ACL hardening fails."""
    path = Path(path)
    if path.is_symlink():
        raise RuntimeError(f"El directorio privado {path} no puede ser un enlace simbólico.")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "nt":
        user = _windows_account()
        # Grant Full Control to the current domain user on the directory
        # itself and inheritable Full Control to future SQLite/secret files.
        result = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F", "/grant", f"{user}:(OI)(CI)F", "/T", "/C"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("No se pudieron asegurar las ACL de NODO con icacls. No se iniciará con datos potencialmente expuestos.")
    else:
        # Protect future SQLite WAL/SHM files and all other files created by
        # this process, not only the files secured after startup.
        os.umask(0o077)
        path.chmod(0o700)


def verify_sqlite_storage(data_dir: Path) -> dict[str, object]:
    """Verify that the data directory supports SQLite create/write/WAL/readback.

    Run once before opening long-lived databases. This catches NTFS ACL,
    read-only volume, and unsupported-filesystem problems at startup instead
    of letting unrelated dashboard endpoints fail later.
    """
    root = Path(data_dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    probe = root / f".nodo-sqlite-preflight-{uuid.uuid4().hex}.db"
    conn: sqlite3.Connection | None = None
    try:
        conn = connect_sqlite(probe, timeout=5)
        mode = str(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]).lower()
        if mode != "wal":
            raise RuntimeError(f"SQLite WAL mode unavailable (reported {mode!r}).")
        conn.execute("CREATE TABLE preflight (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute("INSERT INTO preflight(value) VALUES ('ok')")
        conn.commit()
        cursor = conn.execute("SELECT value FROM preflight WHERE id=1")
        row = cursor.fetchone()
        cursor.close()
        if row is None or row[0] != "ok":
            raise RuntimeError("SQLite write/read preflight returned unexpected data.")
        conn.commit()
        # Closing the connection checkpoints the temporary WAL. Avoid an
        # explicit TRUNCATE checkpoint here: sqlite may report SQLITE_LOCKED
        # when a caller still holds a statement cursor on Windows builds.
        conn.close()
        conn = None
        return {"writable": True, "wal": True, "readback": True}
    except Exception as exc:
        raise RuntimeError(
            f"NODO data directory is not ready for SQLite at {root}: {type(exc).__name__}: {exc}. "
            "Move NODO_DATA_DIR to a local writable NTFS folder and restart."
        ) from exc
    finally:
        if conn is not None:
            conn.close()
        for suffix in ("", "-wal", "-shm"):
            try:
                Path(str(probe) + suffix).unlink(missing_ok=True)
            except OSError:
                pass

def secure_private_file(path: Path) -> None:
    """Restrict an existing private file to its owner (or current Windows user)."""
    path = Path(path)
    if not path.exists() or path.is_symlink() or not path.is_file():
        return
    if os.name == "nt":
        # SQLite sidecars are short-lived and can disappear between exists() and
        # icacls (especially under concurrent Windows requests). They are created
        # inside NODO's owner-only data directory and inherit its explicit (OI)(CI)
        # ACL. Do not race SQLite by reopening/changing ACLs on these transient files.
        if path.name.casefold().endswith(("-journal", "-wal", "-shm")):
            return
        user = _windows_account()
        result = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"No se pudieron asegurar las ACL del archivo privado {path.name}.")
    else:
        path.chmod(0o600)


def secure_data_tree(data_dir: Path) -> None:
    """Harden existing NODO data recursively without following symbolic links."""
    root = Path(data_dir)
    secure_private_directory(root)
    if os.name == "nt":
        # secure_private_directory applies the owner-only ACL recursively.
        return
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        safe_dirs = []
        for name in dirnames:
            child = current_path / name
            if child.is_symlink():
                continue
            child.chmod(0o700)
            safe_dirs.append(name)
        dirnames[:] = safe_dirs
        for name in filenames:
            child = current_path / name
            if child.is_symlink() or not child.is_file():
                continue
            child.chmod(0o600)


def load_or_create_token(data_dir: Path) -> tuple[str, bool]:
    """Return API token and whether a new local token was generated."""
    configured = os.getenv("NODO_API_TOKEN", "").strip()
    if configured:
        if len(configured) < 24:
            raise ValueError("NODO_API_TOKEN must contain at least 24 characters.")
        return configured, False

    secure_private_directory(data_dir)
    token_file = data_dir / "admin.token"
    if token_file.is_symlink():
        raise RuntimeError("admin.token no puede ser un enlace simbólico.")
    if token_file.exists():
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(token_file, flags)
        with os.fdopen(descriptor, "r", encoding="utf-8") as handle:
            token = handle.read(4096).strip()
        if len(token) >= 24:
            secure_private_file(token_file)
            return token, False

    token = secrets.token_urlsafe(36)
    # Exclusive creation prevents following/replacing a pre-existing path.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(token_file, flags, 0o600)
    except FileExistsError:
        # Resolve a concurrent creator safely, without overwriting its token.
        if token_file.is_symlink():
            raise RuntimeError("admin.token no puede ser un enlace simbólico.")
        descriptor = os.open(token_file, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "r", encoding="utf-8") as handle:
            existing = handle.read(4096).strip()
        if len(existing) < 24:
            raise RuntimeError("admin.token existe pero no contiene un token válido.")
        secure_private_file(token_file)
        return existing, False
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(token + "\n")
    secure_private_file(token_file)
    return token, True


def acquire_startup_lock(data_dir: Path):
    """Block until no other process is creating the stores and keys in data_dir.

    Returns an open handle; closing it releases the lock (also if the process dies).
    """
    data_dir.mkdir(parents=True, exist_ok=True)
    handle = (data_dir / ".startup.lock").open("a+b")
    if os.name == "nt":
        import msvcrt

        handle.seek(0)
        while True:
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                break
            except OSError:  # LK_LOCK gives up after ~10 s
                continue
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
    return handle
