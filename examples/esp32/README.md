# Demo ESP32 → MQTT → NODO Edge

La ruta prevista para probar un sensor real, sin controlar actuadores, es:

`DS18B20 / sensor I2C → ESP32 → MQTT TLS → NODO Edge → MCP/API → agente`

## Materiales

- ESP32.
- Sensor de temperatura compatible, por ejemplo DS18B20 con cableado y resistencia adecuados.
- Alimentación USB y montaje de laboratorio seguro.
- Broker MQTT con TLS, credenciales dedicadas y ACLs.

## Publicación

El firmware debe publicar únicamente el esquema MQTT NODO 1.0 documentado en `examples/mqtt/README.md` bajo `nodo/v1/devices/<device_id>/telemetry`.

No uses `setInsecure()` en firmware. Instala y verifica la CA del broker con `setCACert()`. Configura credenciales individuales, desactiva la publicación anónima y limita la ACL al topic del dispositivo. No publiques en brokers públicos.

Todavía no se incluye firmware dependiente de un sensor concreto porque hay que confirmar primero el modelo del sensor, su cableado y la placa. No conectes relés ni motores en esta etapa.

## Firmware de referencia

`esp32_mqtt_telemetry.ino` es una plantilla para ESP32 + DS18B20. Requiere las bibliotecas Arduino `OneWire`, `DallasTemperature`, `PubSubClient` y `ArduinoJson`. Antes de compilar, reemplazá el Wi-Fi, host/puerto MQTT, usuario/clave, ID del dispositivo y certificado CA del broker. El ejemplo usa TLS con verificación de certificado y no contiene `setInsecure()`.

La placa no fue conectada ni probada físicamente en esta sesión. Verificá pinout, alimentación, resistencia de pull-up del DS18B20 y compatibilidad de la versión de cada biblioteca antes de energizar el montaje. El firmware publica únicamente medidas, nunca comandos.
