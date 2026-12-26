# Demo de telemetría MQTT para NODO

Este ejemplo publica telemetría ficticia. No acciona relés, motores ni equipos.

## Tema y esquema

NODO se suscribe únicamente a:

```text
nodo/v1/devices/+/telemetry
```

Mensaje de ejemplo:

```json
{
  "schema_version": "1.0",
  "device_id": "lab-sensor-01",
  "observed_at": "2026-11-20T23:00:00+00:00",
  "values": {
    "temperature_c": 23.5,
    "humidity_pct": 51.2,
    "sample_number": 1
  },
  "quality": "good"
}
```

`device_id` tiene que coincidir con el segmento del topic. `observed_at` debe incluir zona horaria. `values` admite hasta 32 valores escalares: números finitos, booleanos o cadenas cortas. No admite objetos ni listas.

## Prueba en broker local con Mosquitto

1. Instalá Mosquitto en Windows o Linux.
2. Ejecutá el broker con `examples/mqtt/mosquitto.conf`. Esa configuración escucha solo en `127.0.0.1`, permite acceso anónimo y es exclusivamente para laboratorio local.
3. Instalá las dependencias de NODO con `python -m pip install -r requirements.txt`.
4. En la misma consola desde la que iniciás NODO, configurá:

   **PowerShell**
   ```powershell
   $env:NODO_MQTT_BROKER = "127.0.0.1"
   $env:NODO_MQTT_PORT = "1883"
   $env:NODO_MQTT_TLS = "false"
   $env:NODO_MQTT_ALLOW_INSECURE_LOCAL = "true"
   ```

   **CMD**
   ```bat
   set NODO_MQTT_BROKER=127.0.0.1
   set NODO_MQTT_PORT=1883
   set NODO_MQTT_TLS=false
   set NODO_MQTT_ALLOW_INSECURE_LOCAL=true
   ```
5. Reiniciá NODO Edge. El estado MQTT debería pasar a `connected`.
6. En otra consola, ejecutá:

   ```bash
   python examples/mqtt/publish_demo.py --broker 127.0.0.1 --port 1883 --no-tls --count 5
   ```
7. Actualizá el panel. El sensor `lab-sensor-01` debería aparecer en NODO Connect.

Para un broker remoto es obligatorio utilizar TLS, verificación del certificado y credenciales dedicadas. Configurá broker ACLs para que el publicador solo publique en su topic y NODO solo pueda suscribirse al filtro de telemetría. No reutilices credenciales de administrador.

## Límites

- El conector MQTT es de solo lectura: NODO nunca publica comandos.
- Solo se acepta el namespace de telemetría NODO 1.0.
- Payload máximo: 16 KiB.
- Calidad `good` de mensajes retenidos pasa a `uncertain` porque puede ser una última lectura antigua.
- Esta demo no es una certificación de seguridad ni una integración industrial validada.
