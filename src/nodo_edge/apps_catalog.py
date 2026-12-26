"""Capability-based catalogue for desktop, mobile and creative applications.

Catalog entries describe connection strategies, not assertions that a vendor API is
already installed. The status field is intentionally explicit about readiness.
"""
from __future__ import annotations

from typing import Any

# id, display name, category, primary integration routes, capabilities, notes
_APP_ROWS: tuple[tuple[str, str, str, tuple[str, ...], tuple[str, ...], str], ...] = (
    ("blender", "Blender", "3d", ("native_nodo_bridge", "python_addon", "desktop_ui"), ("scene.read", "mesh.create", "material.create", "render", "asset.export"), "Puente local nativo de NODO disponible mediante add-on; requiere Blender y activación local."),
    ("autodesk-maya", "Autodesk Maya", "3d", ("python_plugin", "mcp", "desktop_ui"), ("scene.read", "mesh.edit", "rigging", "animation", "render"), "Requiere instalar/adaptar un plugin Maya; la automatización de escritorio es genérica."),
    ("autodesk-3ds-max", "Autodesk 3ds Max", "3d", ("maxscript_plugin", "mcp", "desktop_ui"), ("scene.read", "mesh.edit", "materials", "render"), "Requiere un adaptador MaxScript o una extensión compatible."),
    ("houdini", "Houdini", "3d", ("python_hom", "mcp", "desktop_ui"), ("procedural_geometry", "simulation", "render"), "Requiere un adaptador Python HOM dentro de Houdini."),
    ("cinema-4d", "Cinema 4D", "3d", ("python_plugin", "mcp", "desktop_ui"), ("scene.read", "modeling", "materials", "render"), "Requiere plugin/API disponible en la instalación."),
    ("zbrush", "ZBrush", "3d", ("file_exchange", "desktop_ui"), ("sculpting", "mesh.export"), "La integración profunda depende de scripting y formato de intercambio disponibles."),
    ("freecad", "FreeCAD", "cad", ("python_macro", "mcp", "desktop_ui"), ("parametric_cad", "technical_drawing", "export"), "Adecuado para macros Python y automatización local controlada."),
    ("fusion-360", "Autodesk Fusion", "cad", ("cloud_api", "python_addin", "desktop_ui"), ("parametric_cad", "manufacturing", "export"), "Requiere credenciales/API o add-in compatible."),
    ("rhino", "Rhino 3D", "cad", ("rhinoscriptsyntax", "grasshopper", "desktop_ui"), ("nurbs", "cad", "parametric_modeling"), "Requiere script/plugin Rhino o Grasshopper."),
    ("onshape", "Onshape", "cad", ("rest_api", "oauth", "desktop_browser"), ("parametric_cad", "documents", "versioning"), "API cloud; registrar OpenAPI/REST y credenciales de usuario."),
    ("solidworks", "SOLIDWORKS", "cad", ("com_api", "desktop_ui"), ("mechanical_cad", "assemblies", "drawings"), "Automatización COM depende de Windows y de la licencia instalada."),
    ("krita", "Krita", "2d-art", ("python_plugin", "desktop_ui", "file_exchange"), ("raster_paint", "layers", "animation"), "Requiere plugin o automatización de interfaz para comandos de edición."),
    ("gimp", "GIMP", "2d-art", ("python_console_plugin", "batch", "desktop_ui"), ("image_edit", "layers", "filters"), "Los procedimientos dependen de la versión de GIMP y sus plugins."),
    ("inkscape", "Inkscape", "2d-art", ("cli", "extensions", "desktop_ui"), ("vector_edit", "svg", "export"), "Puede automatizarse por CLI/extensiones y archivos SVG."),
    ("adobe-photoshop", "Adobe Photoshop", "2d-art", ("uxp_plugin", "com_api", "desktop_ui"), ("raster_edit", "layers", "automation"), "Requiere plugin UXP o API de automatización compatible."),
    ("adobe-illustrator", "Adobe Illustrator", "2d-art", ("uxp_plugin", "jsx_plugin", "desktop_ui"), ("vector_edit", "artboards", "export"), "Requiere extensión/script autorizado."),
    ("affinity-photo", "Affinity Photo", "2d-art", ("file_exchange", "desktop_ui"), ("raster_edit", "export"), "Sin API universal garantizada; usar interfaz y formatos de archivo."),
    ("affinity-designer", "Affinity Designer", "2d-art", ("file_exchange", "desktop_ui"), ("vector_edit", "artboards", "export"), "Sin API universal garantizada; usar interfaz y formatos de archivo."),
    ("figma", "Figma", "design", ("rest_api", "plugin_api", "mcp", "desktop_browser"), ("design_files", "components", "comments"), "API y plugins; los scopes y el acceso dependen de la cuenta."),
    ("penpot", "Penpot", "design", ("plugin_api", "rest_api", "desktop_browser"), ("design_files", "components", "prototyping"), "Preferir plugin/API compatible con la instancia."),
    ("canva", "Canva", "design", ("connect_api", "mcp", "desktop_browser"), ("design_documents", "brand_assets", "export"), "Requiere app/API y permisos concedidos por el propietario."),
    ("vscode", "Visual Studio Code", "code", ("mcp", "extension_api", "cli", "desktop_ui"), ("workspace.read", "workspace.edit", "debug", "terminal"), "La extensión NODO puede habilitar contexto y operaciones del workspace."),
    ("vscodium", "VSCodium", "code", ("extension_api", "cli", "desktop_ui"), ("workspace.read", "workspace.edit", "terminal"), "Compatible con parte del ecosistema de extensiones de VS Code."),
    ("cursor", "Cursor", "code", ("mcp", "extension_api", "workspace", "desktop_ui"), ("workspace.read", "workspace.edit", "agent_context"), "Conectar por MCP/workspace o extensión compatible; no asume API privada."),
    ("jetbrains-intellij", "IntelliJ IDEA", "code", ("plugin_api", "rest_api", "desktop_ui"), ("workspace.read", "workspace.edit", "refactor", "debug"), "Requiere plugin JetBrains o protocolo de IDE."),
    ("jetbrains-pycharm", "PyCharm", "code", ("plugin_api", "rest_api", "desktop_ui"), ("python.workspace", "refactor", "debug", "tests"), "Requiere plugin JetBrains o integración de archivos/proyecto."),
    ("jetbrains-webstorm", "WebStorm", "code", ("plugin_api", "rest_api", "desktop_ui"), ("web.workspace", "refactor", "debug", "tests"), "Requiere plugin JetBrains o integración de archivos/proyecto."),
    ("jetbrains-rider", "JetBrains Rider", "code", ("plugin_api", "rest_api", "desktop_ui"), ("dotnet.workspace", "refactor", "debug", "tests"), "Requiere plugin JetBrains o integración de archivos/proyecto."),
    ("visual-studio", "Visual Studio", "code", ("vsix", "com_api", "desktop_ui"), ("dotnet.workspace", "debug", "build", "tests"), "Requiere extensión VSIX o automatización autorizada."),
    ("zed", "Zed", "code", ("mcp", "extension_api", "workspace"), ("workspace.read", "workspace.edit", "collaboration"), "Usar MCP/workspace si está disponible en la versión instalada."),
    ("sublime-text", "Sublime Text", "code", ("plugin_api", "cli", "desktop_ui"), ("workspace.read", "workspace.edit", "build"), "Requiere plugin o integración por proyecto."),
    ("neovim", "Neovim", "code", ("rpc", "lua_plugin", "mcp"), ("workspace.read", "workspace.edit", "lsp", "terminal"), "RPC/msgpack y plugins permiten una integración específica."),
    ("eclipse", "Eclipse IDE", "code", ("plugin_api", "language_server", "desktop_ui"), ("workspace.read", "workspace.edit", "build", "debug"), "Requiere plugin Eclipse o integración por LSP/workspace."),
    ("android-studio", "Android Studio", "mobile-dev", ("adb", "gradle", "ide_plugin", "desktop_ui"), ("android.build", "android.test", "emulator", "debug"), "NODO ya dispone de un flujo Android mediante SDK/ADB; el IDE requiere instalación local."),
    ("xcode", "Xcode", "mobile-dev", ("xcodebuild", "shortcuts", "desktop_ui"), ("ios.build", "ios.test", "simulator"), "Requiere macOS/Xcode; las capacidades dependen del host."),
    ("godot", "Godot Engine", "game-dev", ("editor_plugin", "cli", "mcp", "desktop_ui"), ("scene.edit", "script.edit", "game.test", "export"), "Se puede integrar mediante EditorPlugin o CLI de proyecto."),
    ("unity", "Unity", "game-dev", ("editor_extension", "package", "cli", "desktop_ui"), ("scene.edit", "asset.import", "game.test", "build"), "Requiere paquete/editor extension y versión compatible."),
    ("unreal-engine", "Unreal Engine", "game-dev", ("python_plugin", "editor_utility", "mcp", "desktop_ui"), ("blueprint", "scene.edit", "asset.import", "render"), "Requiere plugin/editor utility; Python está disponible solo en contextos compatibles."),
    ("roblox-studio", "Roblox Studio", "game-dev", ("plugin_api", "luau", "desktop_ui"), ("scene.edit", "script.edit", "playtest"), "Requiere plugin Roblox Studio y revisión de permisos."),
    ("gamemaker", "GameMaker", "game-dev", ("cli", "project_files", "desktop_ui"), ("project.edit", "build", "test"), "Integración por archivos/CLI; automatización de interfaz como respaldo."),
    ("libreoffice", "LibreOffice", "office", ("uno_api", "cli", "desktop_ui"), ("documents", "spreadsheets", "presentations"), "UNO API permite automatización local por proceso autorizado."),
    ("microsoft-office", "Microsoft Office", "office", ("office_js", "graph_api", "com_api", "desktop_ui"), ("documents", "spreadsheets", "presentations"), "Requiere Graph/Office Scripts o automatización local con permisos."),
    ("onlyoffice", "ONLYOFFICE", "office", ("plugin_api", "rest_api", "desktop_ui"), ("documents", "spreadsheets", "collaboration"), "Requiere integración de servidor o plugin."),
    ("obsidian", "Obsidian", "knowledge", ("plugin_api", "filesystem", "desktop_ui"), ("notes", "knowledge_base", "links"), "Integración mediante plugin y vault seleccionado."),
    ("notion", "Notion", "knowledge", ("rest_api", "mcp", "oauth"), ("pages", "databases", "comments"), "Requiere integración interna de Notion y acceso explícito a páginas."),
    ("audacity", "Audacity", "audio", ("plugin", "macro", "desktop_ui"), ("audio_edit", "tracks", "export"), "Automatización disponible según versión, macros y plugins."),
    ("reaper", "REAPER", "audio", ("reaper_api", "scripts", "mcp", "desktop_ui"), ("daw.project", "tracks", "mixing", "render"), "Requiere ReaScript/extension local y proyecto seleccionado."),
    ("fl-studio", "FL Studio", "audio", ("midi", "plugin", "desktop_ui"), ("daw.project", "patterns", "mixing"), "Integración por MIDI/plugin y automatización visual."),
    ("ableton-live", "Ableton Live", "audio", ("live_api", "midi", "desktop_ui"), ("daw.project", "clips", "devices", "mixing"), "Requiere Ableton Live API/Max for Live o MIDI autorizado."),
    ("davinci-resolve", "DaVinci Resolve", "video", ("scripting_api", "workflow_integration", "desktop_ui"), ("timeline", "color", "audio", "render"), "Las APIs de scripting varían por edición y plataforma."),
    ("premiere-pro", "Adobe Premiere Pro", "video", ("uxp_plugin", "extendscript", "desktop_ui"), ("timeline", "effects", "export"), "Requiere plugin o scripting disponible en la versión instalada."),
    ("kdenlive", "Kdenlive", "video", ("mlt_cli", "project_files", "desktop_ui"), ("timeline", "effects", "render"), "Integración por proyecto MLT, CLI y automatización local."),
    ("shotcut", "Shotcut", "video", ("mlt_cli", "project_files", "desktop_ui"), ("timeline", "filters", "render"), "Integración por archivos de proyecto y CLI."),
    ("obs-studio", "OBS Studio", "streaming", ("obs_websocket", "plugin_api", "desktop_ui"), ("scenes", "sources", "recording", "streaming"), "Conectar OBS WebSocket con contraseña local y permisos explícitos."),
    ("chrome", "Google Chrome", "browser", ("cdp", "browser_extension", "mcp"), ("browser.navigate", "browser.inspect", "browser.automate"), "Preferir Browser connector o extensión/CDP aislado, nunca exponer puerto CDP públicamente."),
    ("firefox", "Mozilla Firefox", "browser", ("webextension", "webdriver", "mcp"), ("browser.navigate", "browser.inspect", "browser.automate"), "Usar extensión/WebDriver con perfil dedicado y permisos explícitos."),
    ("edge", "Microsoft Edge", "browser", ("cdp", "browser_extension", "mcp"), ("browser.navigate", "browser.inspect", "browser.automate"), "Usar extensión/CDP restringido a loopback o navegador conectado."),
    ("discord", "Discord", "communication", ("bot_api", "oauth", "mcp"), ("messages.read", "messages.send", "channels.manage"), "Requiere bot/app propio, scopes y autorización del servidor."),
    ("slack", "Slack", "communication", ("web_api", "oauth", "mcp"), ("messages.read", "messages.send", "files"), "Requiere app de Slack y scopes aprobados por el workspace."),
    ("telegram", "Telegram", "communication", ("bot_api", "mtproto", "mcp"), ("messages.read", "messages.send", "bots"), "Requiere bot token o autorización de cliente; limitar chats y acciones."),
    ("signal", "Signal", "communication", ("signal-cli", "desktop_ui"), ("messages.send",), "No hay API oficial universal; usar implementación local compatible y aprobada."),
    ("zoom", "Zoom", "communication", ("rest_api", "oauth", "desktop_ui"), ("meetings", "recordings", "users"), "Requiere app/API y scopes de cuenta."),
    ("qgis", "QGIS", "gis", ("python_plugin", "processing_cli", "desktop_ui"), ("gis.layers", "geoprocessing", "maps"), "QGIS Python API y plugins locales."),
    ("rstudio", "RStudio", "science", ("addin_api", "rscript", "desktop_ui"), ("r.workspace", "notebooks", "plots"), "RStudio Addins/Rscript según instalación."),
    ("jupyterlab", "JupyterLab", "science", ("server_api", "jupyter_kernel", "mcp"), ("notebooks", "code.execute", "data"), "Requiere token y servidor local/remote de Jupyter debidamente autenticado."),
    ("docker-desktop", "Docker Desktop", "devops", ("docker_api", "cli"), ("containers.read", "containers.manage", "images"), "Operaciones sobre Docker pueden ser de alto impacto; requieren aprobación."),
    ("postman", "Postman", "api-tools", ("postman_api", "cli", "collection_files"), ("api.collections", "api.tests", "environments"), "Requiere API key o CLI local; no importar secretos en logs."),
    ("insomnia", "Insomnia", "api-tools", ("plugin_api", "cli", "project_files"), ("api.collections", "api.tests"), "Integración vía plugin, CLI o archivos de proyecto."),
    ("terminal", "Terminal / Shell", "system", ("restricted_command_runner", "mcp"), ("terminal.read", "terminal.execute"), "NODO no acepta shell arbitrario por el puente universal; usar acciones acotadas de Workbench."),
    ("file-manager", "Administrador de archivos", "system", ("os_accessibility", "desktop_ui"), ("files.list", "files.open"), "Solo puede operar en carpetas concedidas; no se concede acceso global automáticamente."),
)

APP_CATALOG: tuple[dict[str, Any], ...] = tuple(
    {"app_id": row[0], "name": row[1], "category": row[2], "connection_methods": list(row[3]),
     "capabilities": list(row[4]), "integration_status": ("native_bridge" if row[0] == "blender" else "existing_pipeline" if row[0] in {"android-studio", "chrome", "firefox", "edge"} else "adapter_required"),
     "note": row[5], "desktop_agent_fallback": True}
    for row in _APP_ROWS
)


def search_apps(query: str = "", category: str | None = None, limit: int = 30) -> dict[str, Any]:
    if not isinstance(query, str) or len(query) > 200:
        raise ValueError("query must be text up to 200 characters.")
    if category is not None and (not isinstance(category, str) or len(category) > 40):
        raise ValueError("category is invalid.")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100.")
    terms = [x for x in query.casefold().replace("_", " ").split() if x]
    rows: list[tuple[int, dict[str, Any]]] = []
    for app in APP_CATALOG:
        if category and app["category"] != category.casefold():
            continue
        haystack = " ".join([app["app_id"], app["name"], app["category"], app["note"], *app["connection_methods"], *app["capabilities"]]).casefold()
        score = sum(5 if term in app["name"].casefold() else 3 if term in app["app_id"] else 1 for term in terms if term in haystack)
        if terms and score == 0:
            continue
        rows.append((score, app))
    rows.sort(key=lambda item: (-item[0], item[1]["name"]))
    return {"total": len(rows), "returned": min(limit, len(rows)), "categories": sorted({a["category"] for a in APP_CATALOG}), "items": [dict(a, relevance_score=s) for s, a in rows[:limit]],
            "readiness_note": "El catálogo describe rutas de integración. adapter_required no significa que el plugin esté instalado ni que la conexión esté activa."}


def get_app(app_id: str) -> dict[str, Any] | None:
    return next((dict(app) for app in APP_CATALOG if app["app_id"] == app_id), None)
