from __future__ import annotations

from typing import Any

from .storage import Store


SCENARIOS: tuple[dict[str, Any], ...] = (
    {
        "id": "thermal-rise",
        "title": "Aumento térmico progresivo",
        "description": "Simula una subida gradual de temperatura en el compresor hasta superar el umbral configurado.",
        "device_id": "compressor-01",
        "samples_c": [66.0, 69.5, 73.0, 77.5, 81.0, 84.0, 88.5],
        "expected": "threshold_alert",
        "risk": "low",
    },
    {
        "id": "normal-cycle",
        "title": "Ciclo normal estable",
        "description": "Genera un conjunto estable de lecturas para comprobar que no aparezcan alertas por umbral.",
        "device_id": "motor-01",
        "samples_c": [50.8, 51.2, 51.0, 51.4, 50.9, 51.1],
        "expected": "no_threshold_alert",
        "risk": "low",
    },
    {
        "id": "ambient-drift",
        "title": "Deriva del sensor ambiental",
        "description": "Simula una deriva lenta para probar análisis de tendencia sin fingir un diagnóstico industrial.",
        "device_id": "ambient-01",
        "samples_c": [22.0, 23.0, 24.2, 25.5, 27.0, 28.4, 30.0],
        "expected": "trend_visible",
        "risk": "low",
    },
)


class ScenarioEngine:
    """Deterministic, explicitly synthetic scenarios. Never connects to hardware."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self._by_id = {item["id"]: item for item in SCENARIOS}

    def list_scenarios(self) -> list[dict[str, Any]]:
        return [
            {key: value for key, value in item.items() if key != "samples_c"}
            | {"sample_count": len(item["samples_c"]), "simulated_only": True}
            for item in SCENARIOS
        ]

    def run(self, scenario_id: str) -> dict[str, Any]:
        scenario = self._by_id.get(scenario_id)
        if scenario is None:
            raise ValueError(f"Unknown simulation scenario '{scenario_id}'.")
        device = self.store.get_device(scenario["device_id"])
        if device is None:
            raise RuntimeError(f"Scenario device '{scenario['device_id']}' is missing.")

        readings = [
            self.store.add_reading(device["id"], value, "online")
            for value in scenario["samples_c"]
        ]
        threshold = float(device["temperature_warning"])
        peak = max(float(item["temperature"]) for item in readings)
        crossed = peak >= threshold
        if crossed:
            alert = self.store.create_alert(
                f"Escenario simulado: {scenario['title']}",
                f"La simulación registró un máximo de {peak:.1f}{device['unit']} frente al umbral configurado de {threshold:.1f}{device['unit']}. Revisar; no es un diagnóstico real.",
                source="simulation-engine",
            )
        else:
            alert = None
        values = [float(item["temperature"]) for item in readings]
        delta = round(values[-1] - values[0], 2) if len(values) > 1 else 0.0
        result = {
            "device_id": device["id"],
            "sample_count": len(readings),
            "minimum_c": min(values),
            "maximum_c": peak,
            "delta_c": delta,
            "threshold_c": threshold,
            "threshold_crossed": crossed,
            "alert": alert,
            "readings": readings,
            "simulated_only": True,
            "physical_actions": 0,
        }
        run = self.store.add_simulation_run(scenario_id, scenario["title"], result)
        self.store.add_event(
            "warning" if crossed else "info",
            "simulation.completed",
            f"Escenario '{scenario['title']}' completado con datos sintéticos.",
            {"scenario_id": scenario_id, "run_id": run["id"], "device_id": device["id"], "threshold_crossed": crossed},
        )
        return run
