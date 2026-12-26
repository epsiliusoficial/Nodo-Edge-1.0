"""Publish sample NODO v1.0 telemetry to a local or secured MQTT broker."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone

try:
    import paho.mqtt.client as mqtt
except ImportError:
    raise SystemExit("Falta paho-mqtt. Instalá requirements.txt.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--broker", default=os.getenv("NODO_MQTT_BROKER", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("NODO_MQTT_PORT", "8883")))
    parser.add_argument("--device-id", default="lab-sensor-01")
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--count", type=int, default=1, help="Number of samples; 0 means run until Ctrl+C.")
    parser.add_argument("--username", default=os.getenv("NODO_MQTT_USERNAME"))
    parser.add_argument("--password", default=os.getenv("NODO_MQTT_PASSWORD"))
    parser.add_argument("--ca-cert", default=os.getenv("NODO_MQTT_CA_CERT"))
    parser.add_argument("--tls", dest="tls", action="store_true", help="Enable TLS (default).")
    parser.add_argument("--no-tls", dest="tls", action="store_false", help="Disable TLS for a loopback-only local broker.")
    parser.set_defaults(tls=True)
    args = parser.parse_args()

    import ipaddress
    normalized_host = args.broker.strip().strip("[]").lower()
    try:
        loopback = ipaddress.ip_address(normalized_host).is_loopback
    except ValueError:
        loopback = normalized_host == "localhost"
    if not args.tls and not loopback:
        parser.error("Plain MQTT is restricted to localhost/loopback. Use --tls for remote brokers.")
    if not loopback and (not args.username or not args.password):
        parser.error("Remote brokers require dedicated --username and --password credentials.")

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"nodo-demo-{args.device_id[:10]}")
    if args.username:
        if not args.password:
            parser.error("--password or NODO_MQTT_PASSWORD is required with --username.")
        client.username_pw_set(args.username, args.password)
    if args.tls:
        import ssl
        client.tls_set(ca_certs=args.ca_cert, cert_reqs=ssl.CERT_REQUIRED, tls_version=ssl.PROTOCOL_TLS_CLIENT)
        client.tls_insecure_set(False)

    try:
        client.connect(args.broker, args.port, keepalive=45)
        client.loop_start()
        index = 0
        while args.count == 0 or index < args.count:
            index += 1
            payload = {
                "schema_version": "1.0",
                "device_id": args.device_id,
                "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "values": {
                    "temperature_c": round(22.0 + ((index % 7) * 0.7), 2),
                    "humidity_pct": round(48.0 + ((index % 5) * 1.2), 2),
                    "sample_number": index,
                },
                "quality": "good",
            }
            topic = f"nodo/v1/devices/{args.device_id}/telemetry"
            info = client.publish(topic, json.dumps(payload, separators=(",", ":")), qos=1, retain=False)
            info.wait_for_publish(timeout=5)
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                raise RuntimeError(f"MQTT publish failed with code {info.rc}.")
            print(f"Published {topic}: {payload['values']}", flush=True)
            if args.count == 0 or index < args.count:
                time.sleep(max(1.0, args.interval))
    except KeyboardInterrupt:
        print("Stopping publisher.")
    finally:
        client.disconnect()
        client.loop_stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
