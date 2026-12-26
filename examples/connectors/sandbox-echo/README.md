# Sandbox Echo Demo

Ejemplo mínimo del ABI v0.9 de NODO Sandbox: `connector.py:handle`, con objeto JSON de entrada y objeto JSON de salida. Solo usa biblioteca estándar y no accede a red, dispositivos ni secretos.

Este ejemplo está **sin firmar y no está confiado**. No puede ejecutarse tal como está: primero debe revisarse, firmarse con una clave de publicador, confiar explícitamente la clave, importarse al Marketplace y promoverse al catálogo. Después puede ejecutarse exclusivamente en una imagen OCI instalada y revisada.

Desde la raíz del proyecto:

```powershell
nodo-edge connector inspect examples/connectors/sandbox-echo
```

El flujo de empaquetado y firma se documenta en `README.md` bajo “NODO Market + Sandbox”. No copies claves privadas a la carpeta del conector ni las incluyas en el ZIP.
