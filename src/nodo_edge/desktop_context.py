"""Window-aware desktop context with strict identity revalidation.

Windows: native Win32 window enumeration/focus and optional UI Automation via
pywinauto. Linux: X11 through wmctrl/xdotool. Wayland and macOS require their
respective accessibility/session APIs and are reported as unsupported here.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
from typing import Any


def _run(argv: list[str], timeout: float = 5.0, limit: int = 256 * 1024) -> str:
    completed = subprocess.run(argv, shell=False, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=timeout, check=False, close_fds=(os.name != "nt"))
    if len(completed.stdout) > limit or len(completed.stderr) > 16_384:
        raise RuntimeError("La salida de la consulta de ventanas superó el límite seguro.")
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace")[:400]
        raise RuntimeError(detail or f"La consulta de ventanas terminó con código {completed.returncode}.")
    return completed.stdout.decode("utf-8", errors="replace")


def _windows_native() -> list[dict[str, Any]]:
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    rows: list[dict[str, Any]] = []
    EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
    def callback(hwnd: int, _lparam: int) -> bool:
        if not user32.IsWindowVisible(hwnd):
            return True
        length = min(int(user32.GetWindowTextLengthW(hwnd)), 500)
        if length <= 0:
            return True
        title_buffer = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, title_buffer, length + 1)
        title = title_buffer.value.strip()
        if not title:
            return True
        rect = wintypes.RECT()
        if not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
            return True
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        bounds = {"x": int(rect.left), "y": int(rect.top),
                  "width": max(0, int(rect.right - rect.left)), "height": max(0, int(rect.bottom - rect.top))}
        rows.append({"window_id": f"0x{int(hwnd):x}", "title": title[:500], "pid": int(pid.value),
                     "bounds": bounds, "visible": True})
        return len(rows) < 150
    user32.EnumWindows(EnumWindowsProc(callback), 0)
    return rows


def _linux_windows() -> list[dict[str, Any]]:
    wmctrl = shutil.which("wmctrl")
    if wmctrl:
        raw = _run([wmctrl, "-lpG"], timeout=5.0)
        rows = []
        for line in raw.splitlines()[:150]:
            parts = line.split(None, 7)
            if len(parts) < 8:
                continue
            window_id, desktop, pid, x, y, width, height, title = parts
            try:
                rows.append({"window_id": window_id, "title": title[:500], "pid": int(pid),
                             "bounds": {"x": int(x), "y": int(y), "width": int(width), "height": int(height)},
                             "visible": True})
            except ValueError:
                continue
        return rows
    xdotool = shutil.which("xdotool")
    if xdotool:
        ids = _run([xdotool, "search", "--onlyvisible", "--name", ".*"], timeout=5.0).splitlines()[:150]
        rows = []
        for window_id in ids:
            if not window_id.isdigit():
                continue
            try:
                title = _run([xdotool, "getwindowname", window_id], timeout=2.0).strip()
                geometry = _run([xdotool, "getwindowgeometry", "--shell", window_id], timeout=2.0)
                values = dict(line.split("=", 1) for line in geometry.splitlines() if "=" in line)
                pid_raw = _run([xdotool, "getwindowpid", window_id], timeout=2.0).strip()
                rows.append({"window_id": window_id, "title": title[:500], "pid": int(pid_raw),
                             "bounds": {"x": int(values["X"]), "y": int(values["Y"]),
                                        "width": int(values["WIDTH"]), "height": int(values["HEIGHT"])},
                             "visible": True})
            except (RuntimeError, ValueError, KeyError):
                continue
        return rows
    raise RuntimeError("No se encontró wmctrl ni xdotool. En Linux se requiere una sesión gráfica X11; Wayland no está cubierto por este adaptador.")


def _atspi_window(pid: int, expected_title: str):
    """Resolve the exact top-level AT-SPI frame for a PID/title pair."""
    import pyatspi  # type: ignore[import-not-found]
    desktop = pyatspi.Registry.getDesktop(0)
    for app_index in range(desktop.getChildCount()):
        app = desktop.getChildAtIndex(app_index)
        try:
            if int(app.get_process_id()) != int(pid):
                continue
        except Exception:
            continue
        queue = [app]
        scanned = 0
        while queue and scanned < 1200:
            current = queue.pop(0)
            scanned += 1
            try:
                role = str(current.getRoleName() or "").casefold()
                name = str(current.getName() or "")
                if role in {"frame", "window", "dialog"} and name == expected_title:
                    return pyatspi, current
                count = min(int(current.getChildCount()), 300)
                for index in range(count):
                    child = current.getChildAtIndex(index)
                    if child is not None:
                        queue.append(child)
            except Exception:
                continue
    raise RuntimeError("AT-SPI no encontró una ventana accesible cuyo título y PID coincidan con la ventana X11 seleccionada.")


def _atspi_descendants(root: Any, limit: int = 100) -> list[Any]:
    queue = [root]
    found: list[Any] = []
    while queue and len(found) < limit:
        current = queue.pop(0)
        found.append(current)
        try:
            count = min(int(current.getChildCount()), 250)
            for index in range(count):
                child = current.getChildAtIndex(index)
                if child is not None:
                    queue.append(child)
        except Exception:
            continue
    return found


def _atspi_element_info(pyatspi: Any, element: Any) -> dict[str, Any]:
    try:
        state = element.getState()
        visible = bool(state.contains(pyatspi.STATE_SHOWING))
        enabled = bool(state.contains(pyatspi.STATE_ENABLED))
    except Exception:
        visible = enabled = False
    bounds = None
    try:
        rect = element.queryComponent().getExtents(pyatspi.DESKTOP_COORDS)
        bounds = {"x": int(rect.x), "y": int(rect.y), "width": int(rect.width), "height": int(rect.height)}
    except Exception:
        pass
    try:
        name = str(element.getName() or "")[:180]
    except Exception:
        name = ""
    try:
        description = str(element.getDescription() or "")[:180]
    except Exception:
        description = ""
    try:
        role = str(element.getRoleName() or "")[:80]
    except Exception:
        role = ""
    try:
        element.queryEditableText()
        editable = True
    except Exception:
        editable = False
    return {"name": name, "description": description, "role": role,
            "control_type": role, "automation_id": "", "bounds": bounds,
            "enabled": enabled, "visible": visible, "editable": editable}


def list_windows() -> dict[str, Any]:
    system = platform.system()
    if system == "Windows":
        rows = _windows_native()
    elif system == "Linux":
        rows = _linux_windows()
    else:
        raise RuntimeError("El inventario contextual de ventanas está implementado para Windows y Linux/X11. macOS requiere su permiso/API de Accesibilidad específico.")
    return {"platform": system, "window_count": len(rows), "windows": rows,
            "identity_fields": ["window_id", "title", "pid", "bounds"],
            "note": "Los identificadores son efímeros. NODO vuelve a comprobar ID, título, PID y límites antes de cada acción.",
            "semantic_accessibility": "Windows UI Automation opcional; Linux/X11 aporta geometría y foco, no árbol semántico universal."}


def _current_window(window_id: Any) -> dict[str, Any]:
    if not isinstance(window_id, str) or not 1 <= len(window_id) <= 32:
        raise ValueError("window_id debe proceder de desktop.windows.list.")
    rows = list_windows()["windows"]
    found = next((row for row in rows if row["window_id"].casefold() == window_id.casefold()), None)
    if not found:
        raise RuntimeError("La ventana dejó de existir o su ID cambió. Volvé a enumerar las ventanas.")
    return found


def focus_window(window_id: str, expected_title: str, expected_pid: int) -> dict[str, Any]:
    window = _current_window(window_id)
    if window["title"] != expected_title or int(window["pid"]) != expected_pid:
        raise RuntimeError("La identidad de la ventana cambió desde la revisión. No se enfocó.")
    system = platform.system()
    if system == "Windows":
        import ctypes
        if not ctypes.windll.user32.SetForegroundWindow(int(window_id, 16)):
            raise RuntimeError("Windows rechazó el cambio de ventana en primer plano.")
    elif system == "Linux":
        wmctrl = shutil.which("wmctrl")
        xdotool = shutil.which("xdotool")
        if wmctrl:
            _run([wmctrl, "-ia", window_id])
        elif xdotool:
            _run([xdotool, "windowactivate", "--sync", window_id])
        else:
            raise RuntimeError("Se requiere wmctrl o xdotool para enfocar ventanas X11.")
    else:
        raise RuntimeError("El foco contextual no está implementado en este sistema.")
    return {"focused": True, "window_id": window_id, "title": expected_title, "pid": expected_pid}


def inspect_window(window_id: str, expected_title: str, expected_pid: int, include_elements: bool = True) -> dict[str, Any]:
    window = _current_window(window_id)
    if window["title"] != expected_title or int(window["pid"]) != expected_pid:
        raise RuntimeError("La identidad de la ventana cambió. Volvé a inspeccionarla.")
    report: dict[str, Any] = {"window": window, "elements_available": False, "elements": [],
                              "accessibility_backend": "not_available"}
    if not include_elements:
        return report
    if platform.system() == "Linux":
        try:
            pyatspi, root = _atspi_window(int(window["pid"]), expected_title)
            elements = [info for item in _atspi_descendants(root, 100)
                        if (info := _atspi_element_info(pyatspi, item))["visible"]]
            report.update(elements_available=True, elements=elements, accessibility_backend="linux_atspi")
        except ImportError:
            report["accessibility_backend"] = "pyatspi_not_installed"
            report["message"] = "Para controles semánticos en Linux instalá los bindings AT-SPI de tu distribución y ejecutá NODO dentro de una sesión gráfica con accesibilidad activa."
        except Exception as exc:
            report["accessibility_backend"] = "linux_atspi_error"
            report["message"] = f"AT-SPI no pudo leer esta ventana: {type(exc).__name__}. La geometría X11 sigue disponible."
        return report
    if platform.system() != "Windows":
        report["accessibility_backend"] = "not_implemented_for_this_session"
        report["message"] = "El árbol semántico está disponible en Windows/UIA y Linux/AT-SPI opcional. macOS requiere su API de Accesibilidad específica."
        return report
    try:
        from pywinauto import Application  # type: ignore[import-not-found]
        app = Application(backend="uia").connect(handle=int(window_id, 16), timeout=3)
        root = app.window(handle=int(window_id, 16))
        elements = []
        for element in root.descendants()[:100]:
            info = element.element_info
            if not bool(info.visible):
                continue
            rect = info.rectangle
            elements.append({"name": str(info.name or "")[:160], "automation_id": str(info.automation_id or "")[:120],
                             "control_type": str(info.control_type or "")[:80],
                             "bounds": {"x": int(rect.left), "y": int(rect.top), "width": int(rect.width()), "height": int(rect.height())},
                             "enabled": bool(info.enabled), "visible": True,
                             "editable": str(info.control_type or "") == "Edit"})
        report.update(elements_available=True, elements=elements, accessibility_backend="windows_uia")
    except ImportError:
        report["accessibility_backend"] = "pywinauto_not_installed"
        report["message"] = "Para obtener controles semánticos instalá el extra opcional desktop-windows (pywinauto) y mantené habilitado el permiso GUI."
    except Exception as exc:
        report["accessibility_backend"] = "windows_uia_error"
        report["message"] = f"UI Automation no pudo leer esta ventana: {type(exc).__name__}. Puede requerir permisos o una ventana compatible."
    return report


def click_window(window_id: str, expected_title: str, expected_pid: int, x: int, y: int) -> dict[str, Any]:
    window = _current_window(window_id)
    if window["title"] != expected_title or int(window["pid"]) != expected_pid:
        raise RuntimeError("La ventana cambió desde la revisión; se rechazó el clic.")
    bounds = window["bounds"]
    if any(isinstance(v, bool) or not isinstance(v, int) for v in (x, y)) or not 0 <= x < bounds["width"] or not 0 <= y < bounds["height"]:
        raise ValueError("x/y deben ser coordenadas relativas dentro de los límites actuales de la ventana.")
    focus_window(window_id, expected_title, expected_pid)
    if platform.system() == "Windows":
        import pyautogui  # optional dependency
        pyautogui.click(bounds["x"] + x, bounds["y"] + y)
    elif platform.system() == "Linux":
        xdotool = shutil.which("xdotool")
        if not xdotool:
            raise RuntimeError("Se requiere xdotool para hacer clic en una ventana X11.")
        _run([xdotool, "mousemove", "--window", window_id, str(x), str(y), "click", "1"])
    else:
        raise RuntimeError("Clic contextual no implementado en este sistema.")
    return {"clicked": True, "window_id": window_id, "relative": {"x": x, "y": y}, "window_title": expected_title}


def click_accessible(window_id: str, expected_title: str, expected_pid: int,
                     selector: dict[str, str], set_text: str | None = None) -> dict[str, Any]:
    window = _current_window(window_id)
    if window["title"] != expected_title or int(window["pid"]) != expected_pid:
        raise RuntimeError("La identidad de la ventana cambió. No se interactuó con controles obsoletos.")
    if platform.system() == "Linux":
        keys = {key: value for key, value in selector.items() if key in {"name", "description", "role"} and isinstance(value, str) and 0 < len(value) <= 180}
        if not keys or len(keys) != len(selector):
            raise ValueError("En Linux selector admite name, description y role como texto de 1-180 caracteres.")
        if set_text is not None and (not isinstance(set_text, str) or len(set_text) > 2000 or any(ord(ch) < 32 and ch not in "\n\t" for ch in set_text)):
            raise ValueError("set_text debe contener hasta 2000 caracteres imprimibles.")
        pyatspi, root = _atspi_window(int(window["pid"]), expected_title)
        matches = []
        for element in _atspi_descendants(root, 500):
            info = _atspi_element_info(pyatspi, element)
            if info["visible"] and info["enabled"] and all(info.get(key) == value for key, value in keys.items()):
                matches.append((element, info))
        if len(matches) != 1:
            raise RuntimeError(f"El selector AT-SPI debe identificar exactamente un control; coincidencias: {len(matches)}.")
        element, info = matches[0]
        if set_text is not None:
            element.queryEditableText().setTextContents(set_text)
            return {"text_set": True, "selector": keys, "characters": len(set_text), "accessibility_backend": "linux_atspi"}
        actions = element.queryAction()
        allowed_actions = []
        for index in range(actions.nActions):
            action_name = str(actions.getName(index) or "").casefold()
            if action_name in {"click", "activate", "press"}:
                allowed_actions.append(index)
        if len(allowed_actions) != 1 or not actions.doAction(allowed_actions[0]):
            raise RuntimeError("AT-SPI no ofreció una acción click/activate/press única para el control seleccionado.")
        return {"clicked": True, "selector": keys, "control_type": info["role"], "accessibility_backend": "linux_atspi"}
    if platform.system() != "Windows":
        raise RuntimeError("Los selectores semánticos están implementados en Windows/UIA y Linux/AT-SPI. macOS requiere su API de Accesibilidad específica.")
    try:
        from pywinauto import Application  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError("Falta pywinauto. Instalá el extra desktop-windows para usar selectores de accesibilidad.") from exc
    keys = {key: value for key, value in selector.items() if key in {"automation_id", "name", "control_type"} and isinstance(value, str) and 0 < len(value) <= 180}
    if not keys or len(keys) != len(selector):
        raise ValueError("selector admite automation_id, name y control_type como texto de 1-180 caracteres.")
    if set_text is not None and (not isinstance(set_text, str) or len(set_text) > 2000 or any(ord(ch) < 32 and ch not in "\n\t" for ch in set_text)):
        raise ValueError("set_text debe contener hasta 2000 caracteres imprimibles.")
    app = Application(backend="uia").connect(handle=int(window_id, 16), timeout=3)
    root = app.window(handle=int(window_id, 16))
    matches = []
    for element in root.descendants()[:300]:
        info = element.element_info
        if all(str(getattr(info, key, "") or "") == value for key, value in keys.items()):
            matches.append(element)
    if len(matches) != 1:
        raise RuntimeError(f"El selector debe identificar exactamente un control; coincidencias: {len(matches)}.")
    element = matches[0]
    if not element.is_visible() or not element.is_enabled():
        raise RuntimeError("El control seleccionado no está visible o habilitado.")
    focus_window(window_id, expected_title, expected_pid)
    if set_text is None:
        element.click_input()
        return {"clicked": True, "selector": keys, "control_type": str(element.element_info.control_type)}
    if str(element.element_info.control_type) != "Edit":
        raise ValueError("set_text solo está permitido sobre un control UIA de tipo Edit.")
    element.set_edit_text(set_text)
    return {"text_set": True, "characters": len(set_text), "selector": keys}
