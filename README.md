# Nodo Edge 1.0

Un espacio de trabajo que corre en tu computadora, con 497 herramientas para vos y para los asistentes de IA que conectes por MCP: creación de gráficos 2D y 3D, juegos y mods, documentos y cálculos profesionales, estudio, ciberseguridad defensiva, dispositivos por MQTT y Modbus en modo lectura, y más.

Esta es la **edición gratis y local**. No tiene cuentas, pagos ni servidor propio: tus datos quedan en tu equipo. Si conectás un proveedor de IA con tu propia clave, tus pedidos van a ese proveedor.

## Descargar

Desde la [página oficial](https://nodo-edge.pages.dev/) o en [Releases](../../releases/latest). Ahí están los dos ejecutables y sus sumas SHA-256:

| Sistema | Archivo |
|---|---|
| Windows 10 y 11 (64 bits) | `NODO-Edge.exe` |
| Linux x86_64 (glibc 2.39 o posterior, como Ubuntu 24.04) | `NODO-Edge.elf` |

1. Abrí `NODO-Edge.exe`, o en Linux: `chmod +x NODO-Edge.elf && ./NODO-Edge.elf`.
2. Entrá a <http://127.0.0.1:8765>.
3. Pegá el token de acceso. NODO lo crea la primera vez en el archivo `admin.token`, dentro de su carpeta de datos, y la consola indica dónde está.

El `.exe` no tiene firma comercial, así que Windows puede mostrar un aviso. Antes de abrirlo podés comprobar que es el original:

```powershell
Get-FileHash .\NODO-Edge.exe -Algorithm SHA256
```

## Usarlo desde el código

Hace falta Python 3.11 o posterior.

```bash
python -m venv .venv
.venv/Scripts/activate      # Windows; en Linux: source .venv/bin/activate
pip install -e ".[test]"
python launch_nodo_frozen.py
```

En Windows también podés abrir `iniciar.bat`, y en Linux `./run_nodo.sh`.

## Conectar un asistente (MCP)

```json
{"mcpServers": {"nodo-edge": {"command": "nodo-mcp"}}}
```

NODO tiene que estar abierto, con `NODO_API_TOKEN` configurado en el cliente. `run_mcp_windows.bat` hace lo mismo en Windows.

## Pruebas

```bash
python -m pytest -q
```

## Qué no incluye esta edición

Las funciones de los planes de pago y del servicio alojado: automatizaciones y calendarios, creación de equipos de agentes, comparación entre modelos, registro de conectores propios, auditorías avanzadas, cuentas, pagos y panel de administración.

## Límites

- NODO escucha solo en tu equipo. No lo expongas a internet.
- Los cálculos legales, médicos, contables o de seguridad son una ayuda: no reemplazan a un profesional.
- Blender, Android Studio y Docker no vienen incluidos; algunas herramientas los necesitan.

## Licencia

© 2026 Epsilius (Argentina). El código se puede ver, usar y modificar para uso personal no comercial o interno de tu empresa. **No es software de código abierto**: no se puede redistribuir ni ofrecer como servicio. El texto completo está en [LICENSE](LICENSE) y los componentes de terceros en [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

No se aceptan contribuciones externas de código. Para reportar un error o una falla de seguridad: [SUPPORT.md](SUPPORT.md) y [SECURITY.md](SECURITY.md). Contacto: epsiliusoficial@gmail.com.
