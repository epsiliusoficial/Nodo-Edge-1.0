#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""NODO Edge bootstrap launcher. Syntax intentionally compatible with Python 3.7+.

This launcher can be started by an older Python installation and will select a
separately installed Python 3.11+ runtime for the actual NODO application.
It does NOT make the NODO application itself compatible with Python < 3.11.
"""
from __future__ import print_function

import argparse
import getpass
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

MINIMUM = (3, 11)
PREFERRED = ((3, 14), (3, 13), (3, 12), (3, 11))
ROOT = Path(__file__).resolve().parent


def _probe(command):
    try:
        output = subprocess.check_output(
            list(command) + ["-c", "import sys; print('%d.%d|%s' % (sys.version_info[0], sys.version_info[1], sys.executable))"],
            stderr=subprocess.STDOUT,
            universal_newlines=True,
            timeout=8,
        ).strip().splitlines()[-1]
        version_text, executable = output.split("|", 1)
        major, minor = [int(part) for part in version_text.split(".")[:2]]
        if (major, minor) >= MINIMUM and Path(executable).exists():
            return (major, minor), executable
    except Exception:
        return None
    return None



def private_home_dir(environment=None):
    """User-private state root, deliberately outside the release folder."""
    environment = environment or os.environ
    configured = (environment.get("NODO_HOME_DIR") or "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    home = Path.home()
    if os.name == "nt":
        base = environment.get("LOCALAPPDATA") or environment.get("APPDATA") or str(home / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = str(home / "Library" / "Application Support")
    else:
        base = environment.get("XDG_DATA_HOME") or str(home / ".local" / "share")
    return (Path(base).expanduser() / "NODO Edge").resolve()


# The runtime virtual environment also lives outside the distributable source tree.
VENV = private_home_dir() / "runtime" / ".venv-nodo311"


def _is_inside(path, parent):
    try:
        Path(path).resolve().relative_to(Path(parent).resolve())
        return True
    except ValueError:
        return False


def harden_private_path(path, is_directory=False):
    path = Path(path)
    if path.is_symlink():
        raise RuntimeError("La ruta privada no puede ser un enlace simbólico: %s" % path)
    if is_directory:
        path.mkdir(parents=True, exist_ok=True)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        username = os.environ.get("USERNAME") or getpass.getuser()
        domain = (os.environ.get("USERDOMAIN") or "").strip()
        identity = (domain + "\\" + username) if domain else username
        command = ["icacls", str(path), "/inheritance:r", "/grant:r", "%s:F" % identity]
        if is_directory:
            # New files (SQLite databases, WAL/SHM and server.env) inherit the
            # current user's private ACL from this directory.
            command.extend(["/grant", "%s:(OI)(CI)F" % identity, "/T", "/C"])
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30)
        if result.returncode != 0:
            raise RuntimeError("No se pudieron asegurar los permisos privados de %s. NODO no continuará con secretos potencialmente expuestos." % path.name)
    else:
        try:
            path.chmod(0o700 if is_directory else 0o600)
        except OSError:
            # Newly-created config files are chmod'ed after creation below.
            if not is_directory and not path.exists():
                return
            raise
    return path


def load_private_env_file(path, environment):
    """Load KEY=VALUE settings; never executes shell syntax or prints values."""
    path = Path(path)
    if path.is_symlink():
        raise RuntimeError("El archivo de configuración privado no puede ser un enlace simbólico.")
    if not path.is_file():
        return 0
    if path.stat().st_size > 256 * 1024:
        raise RuntimeError("El archivo privado de configuración supera 256 KiB.")
    harden_private_path(path, is_directory=False)
    blocked = {"PATH", "PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "SYSTEMROOT", "COMSPEC", "HOME", "USERPROFILE", "TEMP", "TMP", "NODO_HOME_DIR", "NODO_PRIVATE_ENV_FILE"}
    loaded = 0
    for line_number, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.match(r"^[A-Z][A-Z0-9_]{1,100}$", key) or key in blocked:
            continue
        if value.startswith(("'", '"')) and len(value) >= 2 and value[-1] == value[0]:
            value = value[1:-1]
        if "\x00" in value or len(value) > 16 * 1024:
            raise RuntimeError("Valor inválido o demasiado largo en configuración privada, línea %d." % line_number)
        # Process/service environment always wins over the private file.
        if key not in environment:
            environment[key] = value
            loaded += 1
    return loaded


def _directory_has_content(path):
    path = Path(path)
    return path.exists() and any(path.iterdir())


def validate_private_directory_migration(legacy, destination):
    legacy = Path(legacy)
    destination = Path(destination)
    if legacy == destination or not legacy.exists():
        return
    if legacy.is_symlink():
        raise RuntimeError("La carpeta heredada %s es un enlace simbólico. Revisala manualmente." % legacy.name)
    if not legacy.is_dir():
        raise RuntimeError("La ruta heredada %s no es una carpeta." % legacy.name)
    legacy_has = _directory_has_content(legacy)
    dest_has = _directory_has_content(destination)
    if dest_has and legacy_has:
        raise RuntimeError("Hay datos tanto en la carpeta antigua %s como en la nueva %s. No se fusionarán automáticamente para evitar perder cuentas. Configurá NODO_DATA_DIR/NODO_PROJECTS_DIR o respaldá y migrá manualmente." % (legacy, destination))


def migrate_private_directory(legacy, destination):
    legacy = Path(legacy)
    destination = Path(destination)
    validate_private_directory_migration(legacy, destination)
    if legacy == destination or not legacy.exists():
        return False
    _directory_has_content(legacy)
    dest_has = _directory_has_content(destination)
    if dest_has:
        return False
    if destination.exists():
        destination.rmdir()
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(legacy), str(destination))
    print("[NODO] Datos existentes movidos fuera del código fuente: %s" % destination)
    return True


def select_private_install_home(root, environment):
    """Choose the install-local private folder, migrating the legacy profile safely."""
    root = Path(root).resolve()
    explicit_home = (environment.get("NODO_HOME_DIR") or "").strip()
    portable_flag = str(environment.get("NODO_PORTABLE_MODE", "1")).strip().lower()
    if explicit_home:
        environment.setdefault("NODO_PORTABLE_MODE", "0")
        return Path(explicit_home).expanduser().resolve()
    if portable_flag in ("0", "false", "no", "off"):
        return private_home_dir(environment)
    legacy_home = private_home_dir(environment)
    portable_home = (root / ".nodo-private").resolve()
    validate_private_directory_migration(legacy_home, portable_home)
    migrate_private_directory(legacy_home, portable_home)
    environment["NODO_HOME_DIR"] = str(portable_home)
    environment["NODO_PORTABLE_MODE"] = "1"
    return portable_home


def prepare_private_runtime(root, environment, private_home=None):
    """Load private settings; portable installs keep private state in one protected folder."""
    root = Path(root).resolve()
    private_home = Path(private_home or private_home_dir(environment)).expanduser().resolve()
    portable_home = (root / ".nodo-private").resolve()
    portable_mode = str(environment.get("NODO_PORTABLE_MODE", "0")).strip().lower() in ("1", "true", "yes", "on")
    portable_private = portable_mode and private_home == portable_home
    if _is_inside(private_home, root) and not portable_private:
        raise RuntimeError("NODO_HOME_DIR solo puede estar dentro de la instalación cuando NODO_PORTABLE_MODE=1 y la ruta es .nodo-private.")
    harden_private_path(private_home, is_directory=True)

    configured_env_file = (environment.get("NODO_PRIVATE_ENV_FILE") or "").strip()
    env_file = Path(configured_env_file).expanduser() if configured_env_file else private_home / "server.env"
    if not env_file.is_absolute():
        env_file = (root / env_file).resolve()
    if _is_inside(env_file, root) and not (portable_private and _is_inside(env_file, private_home)):
        raise RuntimeError("NODO_PRIVATE_ENV_FILE debe estar fuera del código, salvo dentro de .nodo-private en modo portable.")
    legacy_env = root / ".env"
    if legacy_env.exists():
        if legacy_env.is_symlink() or not legacy_env.is_file():
            raise RuntimeError("El .env antiguo no es un archivo regular; revisalo manualmente.")
        if env_file.exists():
            raise RuntimeError("Hay un .env dentro del código y server.env privado. No se sobrescribirá ni se dejará una copia potencialmente secreta: compará ambos, mové el que corresponda y volvé a iniciar.")
        env_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(legacy_env), str(env_file))
        print("[NODO] La configuración privada .env fue movida fuera del código fuente.")
    if not env_file.exists():
        template = root / "ops" / "server" / "server.env.example"
        if template.is_file():
            env_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(template), str(env_file))
            print("[NODO] Se creó server.env privado desde la plantilla sin secretos.")
    harden_private_path(env_file.parent, is_directory=True)
    if env_file.exists():
        harden_private_path(env_file, is_directory=False)
    loaded = load_private_env_file(env_file, environment)
    environment["NODO_PRIVATE_ENV_FILE"] = str(env_file)
    if loaded:
        print("[NODO] Se cargaron %d valores de configuración privada (los valores no se muestran)." % loaded)

    legacy_data = root / "data"
    configured_data = (environment.get("NODO_DATA_DIR") or "").strip()
    if configured_data:
        data_dir = Path(configured_data).expanduser()
        if not data_dir.is_absolute():
            data_dir = (root / data_dir).resolve()
    else:
        data_dir = private_home / "data"
    if data_dir.resolve() == legacy_data.resolve():
        data_dir = private_home / "data"
    if _is_inside(data_dir, root) and not (portable_private and _is_inside(data_dir, private_home)):
        raise RuntimeError("NODO_DATA_DIR debe estar fuera del código, salvo dentro de .nodo-private en modo portable.")
    legacy_projects = root / "projects"
    configured_projects = (environment.get("NODO_PROJECTS_DIR") or "").strip()
    if configured_projects:
        projects_dir = Path(configured_projects).expanduser()
        if not projects_dir.is_absolute():
            projects_dir = (root / projects_dir).resolve()
    else:
        projects_dir = private_home / "projects"
    if projects_dir.resolve() == legacy_projects.resolve():
        projects_dir = private_home / "projects"
    if _is_inside(projects_dir, root) and not (portable_private and _is_inside(projects_dir, private_home)):
        raise RuntimeError("NODO_PROJECTS_DIR debe estar fuera del código, salvo dentro de .nodo-private en modo portable.")
    # Preflight both migrations before moving either directory. A conflict or
    # symlink in projects must not leave data/ half-migrated.
    validate_private_directory_migration(legacy_data, data_dir)
    validate_private_directory_migration(legacy_projects, projects_dir)
    migrate_private_directory(legacy_data, data_dir)
    migrate_private_directory(legacy_projects, projects_dir)
    harden_private_path(data_dir, is_directory=True)
    harden_private_path(projects_dir, is_directory=True)
    environment["NODO_DATA_DIR"] = str(data_dir.resolve())
    environment["NODO_PROJECTS_DIR"] = str(projects_dir.resolve())

    return {"home": private_home, "data": data_dir.resolve(), "projects": projects_dir.resolve(), "env_file": env_file.resolve()}


def find_runtime():
    candidates = []
    current = _probe([sys.executable])
    if current:
        candidates.append(current)

    launcher = shutil.which("py") if os.name == "nt" else None
    if launcher:
        for major, minor in PREFERRED:
            found = _probe([launcher, "-%d.%d" % (major, minor)])
            if found:
                candidates.append(found)

    for major, minor in PREFERRED:
        names = ["python%d.%d" % (major, minor), "python%d%d" % (major, minor)]
        if os.name == "nt":
            names.insert(0, "python.exe")
        for name in names:
            executable = shutil.which(name)
            if executable:
                found = _probe([executable])
                if found:
                    candidates.append(found)
                    break

    unique = {}
    for version, executable in candidates:
        unique[executable.lower()] = (version, executable)
    if not unique:
        return None
    return sorted(unique.values(), key=lambda item: item[0], reverse=True)[0]


def venv_python():
    if os.name == "nt":
        return VENV / "Scripts" / "python.exe"
    return VENV / "bin" / "python"


def ensure_environment(runtime_executable):
    executable = venv_python()
    if not executable.exists():
        print("[NODO] Creando entorno aislado con Python 3.11+...")
        subprocess.check_call([runtime_executable, "-m", "venv", str(VENV)], cwd=str(ROOT))
    probe = _probe([str(executable)])
    if not probe or probe[0] < MINIMUM:
        raise RuntimeError("El entorno .venv-nodo311 no usa Python 3.11+. No se modifico ni elimino ningun entorno anterior.")

    requirements = ROOT / "requirements.txt"
    if not requirements.is_file():
        raise RuntimeError("No se encontro requirements.txt en la carpeta de NODO.")
    digest = hashlib.sha256(requirements.read_bytes()).hexdigest()
    marker = VENV / ".nodo-requirements-sha256"
    installed_digest = marker.read_text(encoding="ascii").strip() if marker.exists() else ""
    if installed_digest != digest:
        print("[NODO] Instalando dependencias fijadas del proyecto...")
        subprocess.check_call([str(executable), "-m", "pip", "install", "-r", str(requirements)], cwd=str(ROOT))
        marker.write_text(digest + "\n", encoding="ascii")
    else:
        print("[NODO] Dependencias ya verificadas; se omite la reinstalacion.")
    subprocess.check_call([str(executable), "-m", "pip", "check"], cwd=str(ROOT))
    return executable


def main():
    parser = argparse.ArgumentParser(description="NODO Edge bootstrap compatible con Python 3.7+.")
    parser.add_argument("--host", default=os.environ.get("NODO_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("NODO_PORT", "8765")))
    parser.add_argument("--setup-only", action="store_true", help="prepara el entorno sin iniciar el servidor")
    parser.add_argument(
        "--print-runtime", action="store_true",
        help="imprime la ruta del Python privado ya instalado y termina (para lanzadores MCP)",
    )
    args = parser.parse_args()

    if sys.version_info < (3, 7):
        print("Este iniciador necesita Python 3.7 o superior. El runtime de NODO necesita Python 3.11+.")
        return 2
    if not 1 <= args.port <= 65535:
        print("Puerto invalido: debe estar entre 1 y 65535.")
        return 2
    if args.host not in ("127.0.0.1", "localhost", "0.0.0.0"):
        print("Host no permitido. Usa 127.0.0.1 para local o 0.0.0.0 para LAN controlada.")
        return 2

    print("NODO EDGE - BOOTSTRAP")
    print("Iniciador actual: Python %d.%d" % (sys.version_info[0], sys.version_info[1]))
    print("NODO runtime requerido: Python 3.11 o superior")
    environment = os.environ.copy()
    try:
        # New installations are portable by default: credentials, SQLite state,
        # projects and the selected Python runtime live in .nodo-private beside
        # the launcher. Existing default-profile data is moved intact on first
        # launch; conflicting non-empty locations fail closed instead of merging.
        select_private_install_home(ROOT, environment)
        private_layout = prepare_private_runtime(ROOT, environment)
        global VENV
        VENV = private_layout["home"] / "runtime" / ".venv-nodo311"
        harden_private_path(VENV.parent, is_directory=True)
    except Exception as exc:
        print("Error preparando la infraestructura privada de NODO: %s" % exc)
        return 4

    # MCP launchers must reuse the exact private interpreter selected by the
    # bootstrap. They must not assume a project-local .venv exists. This mode
    # deliberately does not create/install the environment or start a server.
    if args.print_runtime:
        executable = venv_python()
        probe = _probe([str(executable)]) if executable.is_file() else None
        if not probe or probe[0] < MINIMUM:
            print("ERROR: El runtime privado de NODO no existe o no es Python 3.11+. Ejecuta run_windows.bat primero.", file=sys.stderr)
            return 5
        print(str(executable.resolve()))
        return 0
    runtime = find_runtime()
    if not runtime:
        print("No encontre Python 3.11+ instalado.")
        if os.name == "nt":
            print("Instala Python 3.11 o superior desde https://www.python.org/downloads/windows/ y vuelve a ejecutar este archivo.")
            print("Si usas el lanzador py, verifica las versiones con: py -0p")
        else:
            print("Instala Python 3.11 o superior y vuelve a ejecutar este archivo.")
        return 3

    version, runtime_executable = runtime
    print("Runtime seleccionado: Python %d.%d (%s)" % (version[0], version[1], runtime_executable))
    try:
        executable = ensure_environment(runtime_executable)
    except subprocess.CalledProcessError as exc:
        print("No se pudieron preparar las dependencias (codigo %s). NODO no se iniciara." % exc.returncode)
        return int(exc.returncode or 1)
    except Exception as exc:
        print("Error de preparacion: %s" % exc)
        return 1

    if args.setup_only:
        print("Entorno NODO preparado correctamente.")
        return 0

    if args.host == "0.0.0.0":
        print("AVISO: NODO sera accesible desde la red local. Usa solo una Wi-Fi de confianza y no abras el puerto a Internet.")
        try:
            import socket
            hostname = socket.gethostname()
            addresses = sorted(set(item[4][0] for item in socket.getaddrinfo(hostname, None) if item[0] == socket.AF_INET))
            for address in addresses:
                if not address.startswith("127."):
                    print("Abrir desde el celular: http://%s:%d" % (address, args.port))
        except Exception:
            pass

    environment["PYTHONPATH"] = str(ROOT / "src") + (os.pathsep + environment["PYTHONPATH"] if environment.get("PYTHONPATH") else "")
    environment["NODO_HOST"] = args.host
    environment["NODO_PORT"] = str(args.port)
    if args.host == "0.0.0.0":
        environment["NODO_ALLOW_REMOTE"] = "true"
        environment["NODO_ALLOW_PRIVATE_LAN_HTTP"] = "true"
    else:
        environment["NODO_ALLOW_PRIVATE_LAN_HTTP"] = "false"
    print("Panel: http://%s:%d" % ("127.0.0.1" if args.host == "0.0.0.0" else args.host, args.port))
    print("Datos privados: %s" % private_layout["data"])
    print("Proyectos privados: %s" % private_layout["projects"])
    print("Configuración privada: %s" % private_layout["env_file"])
    print("Entorno Python privado: %s" % VENV)
    print("Token local: %s" % (private_layout["data"] / "admin.token"))
    print("Presiona Ctrl+C para cerrar NODO.")
    try:
        return subprocess.call(
            [str(executable), "-m", "uvicorn", "nodo_edge.api:app", "--host", args.host, "--port", str(args.port)],
            cwd=str(ROOT), env=environment,
        )
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
