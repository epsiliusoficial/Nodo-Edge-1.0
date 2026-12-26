# NODO Mesh Sync — ejemplo de intercambio seguro y diferido

Mesh v0.10 solo admite snapshots de telemetría firmados. No acepta comandos ni ejecuta acciones.

## 1. Enrolar ambos nodos

En A y B:

```bash
nodo-edge mesh init
nodo-edge mesh public-key
```

Compartí `node_id` y `public_key` entre administradores por un canal autenticado independiente. Enrolá el otro nodo con `POST /api/mesh/peers` (admin) en ambos sentidos si necesitás intercambio bidireccional. Nunca confíes en una clave recibida únicamente por el propio Mesh.

## 2. Crear un snapshot y firmarlo

Usá `snapshot.example.json` como base y editá el ID, equipo, fecha y mediciones:

```bash
nodo-edge mesh create-message --recipient node_DESTINO --payload snapshot.json --output message.json
```

La identidad local firma el envelope Ed25519. No compartas la clave privada ni la contraseña.

## 3. Encolar y entregar cuando haya red

En el nodo emisor:

```bash
nodo-edge mesh sync enqueue --url https://nodo-destino.example/api/mesh/inbox --message message.json
nodo-edge mesh sync status
nodo-edge mesh sync push --limit 10
```

El outbox persiste localmente. Si el receptor acepta el mensaje y la respuesta se pierde, el emisor reintentará el mismo sobre; el receptor reconoce el mismo UUID y contenido firmado y confirma duplicado sin crear una segunda medición.

## 4. Worker automático opt-in

Para que NODO envíe automáticamente mensajes ya encolados, configurá antes de iniciar el servicio:

```bash
NODO_MESH_SYNC_ENABLED=true
NODO_MESH_SYNC_INTERVAL_SECONDS=30
```

Está desactivado por defecto. El worker solo envía a pares todavía activos; revocar un peer bloquea la cola pendiente. Requiere endpoint HTTPS con certificado válido. No sigue redirecciones.

## 5. Reconciliación y garantías

- Entrega al menos una vez; la deduplicación del receptor hace idempotente el reenvío de envelopes exactos.
- Ventana máxima de entrega de siete días; desfase hacia el futuro de cinco minutos; ledger anti-replay de 15 días.
- Reintentos exponenciales desde 15 segundos hasta 6 horas; máximo 12 intentos automáticos. Un retry admin reinicia el presupuesto si el sobre no venció.
- Fencing tokens impiden que un worker viejo sobrescriba la entrega de un worker nuevo.
- La cabeza de snapshots se elige por `observed_at` UTC y, en empate, `snapshot_id`. Mismo ID/fecha con payload diferente queda marcado `conflict_same_version`.
- La respuesta HTTP se valida por HTTPS/CA, message ID y node ID. El ACK no tiene firma Ed25519 separada.
- Los snapshots son `external_untrusted_telemetry`: no se mezclan con telemetría local y no ejecutan acciones.

Mesh sigue sin descubrimiento automático, multi-hop ni consenso distribuido. La firma demuestra qué clave creó el sobre, no que el sensor o el dato sean verdaderos.
