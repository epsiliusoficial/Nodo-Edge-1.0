# NODO Modbus TCP (solo lectura)

1. Copiá `devices.example.json` como `data/modbus-devices.json`.
2. Reemplazá la IP de ejemplo por la dirección privada de un simulador o PLC de laboratorio.
3. Confirmá el mapa de registros con documentación del fabricante y con personal OT autorizado.
4. Reiniciá NODO o llamá a `POST /api/connectors/modbus/reload` con el token de administrador.
5. Otorgá a un agente únicamente el scope `modbus:read`.
6. Invocá `read_modbus_device` o `POST /api/connectors/modbus/devices/plc-linea-01/read`.

NODO acepta solamente direcciones IP literales loopback, privadas o link-local. DNS, IP públicas, multicast, reservadas y no especificadas se rechazan. El host, puerto, unit id, function code, dirección y tipo de dato provienen únicamente del archivo local administrado; los agentes no pueden alterarlos.

El cliente implementa exclusivamente Modbus function codes 1, 2, 3 y 4 (Read Coils, Read Discrete Inputs, Read Holding Registers, Read Input Registers). No contiene funciones de escritura 5, 6, 15 ni 16. Cada lectura es manual y bajo demanda; no se realiza polling automático. El adaptador no está certificado para operaciones OT críticas.

`address` usa el índice PDU de 0 a 65535 (por ejemplo, un registro de referencia 40001 suele mapear a address 0, pero se debe verificar el mapa del equipo). Tipos soportados: `bool`, `u16`, `i16`, `u32`, `i32`, `f32`; `word_order` afecta solamente tipos de 32 bits.

## Prueba de laboratorio

Usá un simulador Modbus TCP aislado y confirma primero que expone solamente un mapa de lectura. No apuntes el ejemplo a una IP de producción sin una revisión OT y una ventana de mantenimiento autorizada.
