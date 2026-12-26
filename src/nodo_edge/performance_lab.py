"""Persistent, privacy-preserving paired benchmark records for NODO workflows.

The lab measures workflow outcomes around connected models. It never stores prompts,
model outputs, project files, credentials or secrets and never calls an AI provider.
"""
from __future__ import annotations

import math
import hashlib
import random
import re
import sqlite3
import statistics
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import secure_private_directory, secure_private_file
from .sqlite_utils import connect_sqlite


class PerformanceLabError(ValueError):
    """A benchmark record or query is invalid or conflicts with an existing run."""


_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_SAFE_LABEL_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,96}$")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _number(value: Any, label: str, minimum: float, maximum: float, *, allow_none: bool = False) -> float | None:
    if value is None and allow_none:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PerformanceLabError(f"{label} must be a finite number.")
    result = float(value)
    if not math.isfinite(result) or result < minimum or result > maximum:
        raise PerformanceLabError(f"{label} must be between {minimum} and {maximum}.")
    return result


def _integer(value: Any, label: str, minimum: int, maximum: int, *, allow_none: bool = False) -> int | None:
    if value is None and allow_none:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise PerformanceLabError(f"{label} must be an integer between {minimum} and {maximum}.")
    return value


def _label(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _SAFE_LABEL_RE.fullmatch(value.strip()):
        raise PerformanceLabError(f"{name} must contain 1-96 printable characters.")
    clean = value.strip()
    if re.search(r"(?i)(api[_ -]?key|access[_ -]?token|refresh[_ -]?token|password|passwd|secret|authorization|bearer)\s*[:=]", clean):
        raise PerformanceLabError(f"{name} must not contain credential-like material.")
    if clean.casefold().startswith(("sk-", "ghp_", "xoxb-", "nodo_agent_")):
        raise PerformanceLabError(f"{name} must not resemble a credential.")
    return clean


def _identifier(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise PerformanceLabError(f"{name} must be a short identifier using letters, digits, dot, underscore, colon or hyphen.")
    return value


class PerformanceLabService:
    """Store bounded run metadata and produce honest paired workflow comparisons."""

    CONDITIONS = {"baseline", "nodo"}
    OBJECTIVES = {"balanced", "quality", "speed", "cost"}
    MAX_RECORDS = 50000
    BOOTSTRAP_MIN_SAMPLES = 10
    BOOTSTRAP_MAX_SAMPLES = 500
    BOOTSTRAP_RESAMPLES = 1000
    _WILSON_Z_95 = 1.959963984540054

    def __init__(self, database: Path | str, *, max_records: int = 50000) -> None:
        self.database = Path(database).expanduser()
        if isinstance(max_records, bool) or not isinstance(max_records, int) or not 100 <= max_records <= self.MAX_RECORDS:
            raise ValueError("max_records must be between 100 and 50000.")
        secure_private_directory(self.database.parent)
        if self.database.is_symlink():
            raise RuntimeError("Performance Lab database cannot be a symbolic link.")
        self.max_records = max_records
        self._init_db()
        secure_private_file(self.database)

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS performance_runs(
                run_id TEXT PRIMARY KEY,
                suite_id TEXT NOT NULL,
                case_id TEXT NOT NULL,
                replicate INTEGER NOT NULL,
                condition TEXT NOT NULL CHECK(condition IN ('baseline','nodo')),
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                elapsed_ms REAL NOT NULL,
                input_tokens INTEGER,
                output_tokens INTEGER,
                cost_usd REAL,
                quality_score REAL NOT NULL,
                success INTEGER NOT NULL CHECK(success IN (0,1)),
                defects INTEGER,
                retries INTEGER,
                created_at TEXT NOT NULL,
                UNIQUE(suite_id,case_id,replicate,condition,provider,model)
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_performance_suite ON performance_runs(suite_id,created_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_performance_model ON performance_runs(provider,model,suite_id)")

    def plan(self, *, suite_id: Any, case_ids: Any, provider: Any, model: Any,
             replicates: Any = 3, seed: Any = 20261216) -> dict[str, Any]:
        """Create a reproducible randomized/counterbalanced baseline-vs-NODO plan.

        This creates no measurements and calls no provider. The host is expected
        to execute each listed run and submit the observed metadata via record().
        """
        suite = _identifier(suite_id, "suite_id")
        provider_label = _label(provider, "provider")
        model_label = _label(model, "model")
        replicate_count = _integer(replicates, "replicates", 1, 100)
        if not isinstance(case_ids, list) or not 1 <= len(case_ids) <= 100:
            raise PerformanceLabError("case_ids must be a list containing 1-100 unique case identifiers.")
        cases = [_identifier(item, "case_id") for item in case_ids]
        if len(set(cases)) != len(cases):
            raise PerformanceLabError("case_ids must be unique.")
        if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**32 - 1:
            raise PerformanceLabError("seed must be an integer from 0 to 4294967295.")
        rng = random.Random(seed)
        case_order = list(cases)
        rng.shuffle(case_order)
        plan_id = "nplan_" + hashlib.sha256(
            (suite + "|" + "|".join(sorted(cases)) + f"|{provider_label}|{model_label}|{replicate_count}|{seed}").encode("utf-8")
        ).hexdigest()[:20]
        runs: list[dict[str, Any]] = []
        case_first: dict[str, str] = {}
        for case in case_order:
            first = rng.choice(["baseline", "nodo"])
            case_first[case] = first
            for replicate in range(1, replicate_count + 1):
                first_condition = first if replicate % 2 == 1 else ("nodo" if first == "baseline" else "baseline")
                second_condition = "nodo" if first_condition == "baseline" else "baseline"
                for order, condition in enumerate((first_condition, second_condition), start=1):
                    runs.append({
                        "run_index": len(runs) + 1, "case_id": case, "replicate": replicate,
                        "condition": condition, "order_within_pair": order,
                        "suite_id": suite, "provider": provider_label, "model": model_label,
                    })
        return {
            "schema": "nodo.performance-lab.plan.v1", "plan_id": plan_id, "suite_id": suite,
            "provider": provider_label, "model": model_label, "case_count": len(cases),
            "replicates_per_case": replicate_count, "paired_runs": len(cases) * replicate_count,
            "total_runs": len(runs), "randomization": {"seed": seed, "case_order": case_order,
                "first_condition_by_case": case_first, "counterbalanced": True},
            "runs": runs,
            "next_steps": ["Ejecutá cada run en el host con los mismos inputs y configuración.",
                           "Registrá cada medición con nodo_performance_benchmark_record usando suite_id/case_id/replicate/condition/proveedor/modelo exactos.",
                           "Consultá nodo_performance_benchmark_report cuando terminen ambos brazos de cada par."],
            "limitations": ["El plan no ejecuta modelos, herramientas ni proveedores.",
                            "NODO no verifica independientemente los tiempos, tokens, costes o puntuaciones reportados por el host.",
                            "La rúbrica de calidad debe mantenerse idéntica y, preferentemente, aplicarse a resultados anonimizados."],
            "evidence": {"measurements_created": 0, "provider_calls": 0, "source": "randomized_counterbalanced_plan_only"},
        }

    def record(self, *, suite_id: Any, case_id: Any, condition: Any, provider: Any, model: Any,
               elapsed_ms: Any, quality_score: Any, success: Any, replicate: Any = 1,
               input_tokens: Any = None, output_tokens: Any = None, cost_usd: Any = None,
               defects: Any = None, retries: Any = None) -> dict[str, Any]:
        suite = _identifier(suite_id, "suite_id")
        case = _identifier(case_id, "case_id")
        if not isinstance(condition, str) or condition not in self.CONDITIONS:
            raise PerformanceLabError("condition must be baseline or nodo.")
        provider_label = _label(provider, "provider")
        model_label = _label(model, "model")
        duration = _number(elapsed_ms, "elapsed_ms", 0.001, 86_400_000)
        quality = _number(quality_score, "quality_score", 0, 100)
        if not isinstance(success, bool):
            raise PerformanceLabError("success must be boolean.")
        run_replicate = _integer(replicate, "replicate", 1, 100)
        tokens_in = _integer(input_tokens, "input_tokens", 0, 1_000_000_000, allow_none=True)
        tokens_out = _integer(output_tokens, "output_tokens", 0, 1_000_000_000, allow_none=True)
        cost = _number(cost_usd, "cost_usd", 0, 1_000_000, allow_none=True)
        defect_count = _integer(defects, "defects", 0, 1_000_000, allow_none=True)
        retry_count = _integer(retries, "retries", 0, 1_000_000, allow_none=True)
        run_id = "nperf_" + uuid.uuid4().hex[:20]
        created = _utc_now()
        try:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("""INSERT INTO performance_runs
                    (run_id,suite_id,case_id,replicate,condition,provider,model,elapsed_ms,input_tokens,output_tokens,cost_usd,quality_score,success,defects,retries,created_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (run_id, suite, case, run_replicate, condition, provider_label, model_label,
                     duration, tokens_in, tokens_out, cost, quality, int(success), defect_count, retry_count, created))
                conn.execute("DELETE FROM performance_runs WHERE run_id IN (SELECT run_id FROM performance_runs ORDER BY created_at DESC LIMIT -1 OFFSET ?)", (self.max_records,))
                conn.commit()
        except sqlite3.IntegrityError as exc:
            raise PerformanceLabError("A run already exists for this suite/case/replicate/condition/provider/model. Increment replicate instead of overwriting evidence.") from exc
        return {
            "schema": "nodo.performance-lab.record.v1", "run_id": run_id,
            "suite_id": suite, "case_id": case, "replicate": run_replicate,
            "condition": condition, "provider": provider_label, "model": model_label,
            "recorded": True, "stored_content": "metadata only; no prompts, outputs, files, arguments, credentials or secrets",
        }

    @staticmethod
    def _median(values: list[float]) -> float | None:
        return round(float(statistics.median(values)), 4) if values else None

    @staticmethod
    def _mean(values: list[float]) -> float | None:
        return round(float(statistics.fmean(values)), 4) if values else None

    @staticmethod
    def _percentile(sorted_values: list[float], probability: float) -> float:
        """Linear-interpolated percentile of an already sorted non-empty list."""
        if not sorted_values:
            raise ValueError("percentile requires at least one value")
        if len(sorted_values) == 1:
            return float(sorted_values[0])
        position = (len(sorted_values) - 1) * probability
        lower = int(math.floor(position))
        upper = int(math.ceil(position))
        if lower == upper:
            return float(sorted_values[lower])
        fraction = position - lower
        return float(sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * fraction)

    @classmethod
    def _bootstrap_median_ci(cls, values: list[float], *, seed_material: str) -> dict[str, Any]:
        """Return a deterministic percentile-bootstrap CI for a median.

        The bootstrap is deliberately bounded to 500 observations and 1,000
        resamples. For smaller datasets, all observations are used. A stable
        seed makes reports reproducible without storing random state or raw
        request/response data.
        """
        total = len(values)
        if total < cls.BOOTSTRAP_MIN_SAMPLES:
            return {
                "available": False,
                "reason": "insufficient_samples",
                "observed_samples": total,
                "required_samples": cls.BOOTSTRAP_MIN_SAMPLES,
                "confidence_level": 0.95,
                "method": "percentile_bootstrap_median",
            }
        clean = [float(value) for value in values]
        sample_count = min(total, cls.BOOTSTRAP_MAX_SAMPLES)
        seed = int.from_bytes(hashlib.sha256(seed_material.encode("utf-8")).digest()[:8], "big")
        rng = random.Random(seed)
        if total > sample_count:
            sample = rng.sample(clean, sample_count)
        else:
            sample = clean
        n = len(sample)
        boot_medians: list[float] = []
        for _ in range(cls.BOOTSTRAP_RESAMPLES):
            draw = [sample[rng.randrange(n)] for _ in range(n)]
            boot_medians.append(float(statistics.median(draw)))
        boot_medians.sort()
        return {
            "available": True,
            "lower": round(cls._percentile(boot_medians, 0.025), 4),
            "upper": round(cls._percentile(boot_medians, 0.975), 4),
            "confidence_level": 0.95,
            "method": "deterministic_percentile_bootstrap_median",
            "observed_samples": total,
            "bootstrap_sample_count": sample_count,
            "resamples": cls.BOOTSTRAP_RESAMPLES,
            "sample_cap_applied": total > sample_count,
        }

    @classmethod
    def _wilson_lower_bound(cls, successes: int, total: int) -> float:
        """Conservative two-sided 95% Wilson lower bound, in percent."""
        if total <= 0:
            raise ValueError("total must be positive")
        if not 0 <= successes <= total:
            raise ValueError("successes must be between zero and total")
        z = cls._WILSON_Z_95
        p = successes / total
        z2 = z * z
        denominator = 1.0 + z2 / total
        center = p + z2 / (2.0 * total)
        margin = z * math.sqrt((p * (1.0 - p) / total) + (z2 / (4.0 * total * total)))
        return round(max(0.0, (center - margin) / denominator) * 100.0, 4)

    def _rows(self, suite_id: str | None = None, provider: str | None = None, model: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in (("suite_id", suite_id), ("provider", provider), ("model", model)):
            if value is not None:
                clauses.append(f"{column}=?")
                params.append(value)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM performance_runs" + where + " ORDER BY created_at DESC LIMIT 50000", params).fetchall()
        return [dict(row) for row in rows]

    def report(self, *, suite_id: Any = None, provider: Any = None, model: Any = None) -> dict[str, Any]:
        suite = _identifier(suite_id, "suite_id") if suite_id is not None else None
        provider_label = _label(provider, "provider") if provider is not None else None
        model_label = _label(model, "model") if model is not None else None
        rows = self._rows(suite, provider_label, model_label)
        groups: dict[tuple[Any, ...], dict[str, dict[str, Any]]] = defaultdict(dict)
        for row in rows:
            key = (row["suite_id"], row["case_id"], row["replicate"], row["provider"], row["model"])
            groups[key][row["condition"]] = row
        pairs: list[dict[str, Any]] = []
        for key, conditions in groups.items():
            baseline, nodo = conditions.get("baseline"), conditions.get("nodo")
            if not baseline or not nodo:
                continue
            baseline_tokens = None if baseline["input_tokens"] is None or baseline["output_tokens"] is None else baseline["input_tokens"] + baseline["output_tokens"]
            nodo_tokens = None if nodo["input_tokens"] is None or nodo["output_tokens"] is None else nodo["input_tokens"] + nodo["output_tokens"]
            baseline_cost, nodo_cost = baseline["cost_usd"], nodo["cost_usd"]
            baseline_defects, nodo_defects = baseline["defects"], nodo["defects"]
            baseline_retries, nodo_retries = baseline["retries"], nodo["retries"]
            pairs.append({
                "suite_id": key[0], "case_id": key[1], "replicate": key[2], "provider": key[3], "model": key[4],
                "time_speedup_x": round(baseline["elapsed_ms"] / nodo["elapsed_ms"], 4),
                "baseline_elapsed_ms": baseline["elapsed_ms"], "nodo_elapsed_ms": nodo["elapsed_ms"],
                "quality_delta_points": round(nodo["quality_score"] - baseline["quality_score"], 4),
                "baseline_quality": baseline["quality_score"], "nodo_quality": nodo["quality_score"],
                "success_delta": int(nodo["success"]) - int(baseline["success"]),
                "token_reduction_percent": round((baseline_tokens - nodo_tokens) / baseline_tokens * 100, 4) if baseline_tokens and nodo_tokens is not None else None,
                "baseline_tokens": baseline_tokens, "nodo_tokens": nodo_tokens,
                "cost_reduction_percent": round((baseline_cost - nodo_cost) / baseline_cost * 100, 4) if baseline_cost is not None and baseline_cost > 0 and nodo_cost is not None else None,
                "baseline_cost_usd": baseline_cost, "nodo_cost_usd": nodo_cost,
                "defects_reduction_percent": round((baseline_defects - nodo_defects) / baseline_defects * 100, 4) if baseline_defects is not None and baseline_defects > 0 and nodo_defects is not None else None,
                "retries_reduction_percent": round((baseline_retries - nodo_retries) / baseline_retries * 100, 4) if baseline_retries is not None and baseline_retries > 0 and nodo_retries is not None else None,
            })
        speeds = [p["time_speedup_x"] for p in pairs]
        quality = [p["quality_delta_points"] for p in pairs]
        success = [p["success_delta"] for p in pairs]
        token_savings = [p["token_reduction_percent"] for p in pairs if p["token_reduction_percent"] is not None]
        cost_savings = [p["cost_reduction_percent"] for p in pairs if p["cost_reduction_percent"] is not None]
        seed_prefix = f"{suite or '*'}|{provider_label or '*'}|{model_label or '*'}"
        confidence_intervals = {
            "time_speedup_x": self._bootstrap_median_ci(speeds, seed_material=seed_prefix + "|time_speedup"),
            "quality_delta_points": self._bootstrap_median_ci(quality, seed_material=seed_prefix + "|quality_delta"),
            "success_delta": self._bootstrap_median_ci([float(value) for value in success], seed_material=seed_prefix + "|success_delta"),
            "token_reduction_percent": self._bootstrap_median_ci(token_savings, seed_material=seed_prefix + "|token_reduction"),
            "cost_reduction_percent": self._bootstrap_median_ci(cost_savings, seed_material=seed_prefix + "|cost_reduction"),
        }
        pair_count = len(pairs)
        evidence_grade = "no_evidence" if pair_count == 0 else "very_limited" if pair_count < 5 else "exploratory" if pair_count < self.BOOTSTRAP_MIN_SAMPLES else "paired_estimate_with_bootstrap_interval"
        return {
            "schema": "nodo.performance-lab.report.v1",
            "filters": {"suite_id": suite, "provider": provider_label, "model": model_label},
            "stored_runs": len(rows), "complete_pairs": pair_count,
            "unpaired_runs": len(rows) - pair_count * 2,
            "evidence_grade": evidence_grade,
            "measurement_provenance": "host-reported metadata; NODO stores supplied measurements but does not independently instrument provider calls or hardware",
            "summary": {
                "median_time_speedup_x": self._median(speeds), "mean_time_speedup_x": self._mean(speeds),
                "median_quality_delta_points": self._median(quality), "mean_quality_delta_points": self._mean(quality),
                "success_improved_pairs": sum(1 for item in success if item > 0),
                "success_worsened_pairs": sum(1 for item in success if item < 0),
                "median_token_reduction_percent": self._median(token_savings),
                "median_cost_reduction_percent": self._median(cost_savings),
            },
            "confidence_intervals_95": confidence_intervals,
            "statistical_method": {
                "paired_unit": "suite_id + case_id + replicate + provider + model",
                "interval": "deterministic percentile bootstrap of the median",
                "minimum_pairs": self.BOOTSTRAP_MIN_SAMPLES,
                "maximum_bootstrap_observations": self.BOOTSTRAP_MAX_SAMPLES,
                "resamples": self.BOOTSTRAP_RESAMPLES,
                "seed": "stable per report filters and metric; no provider calls",
            },
            "pairs_returned": min(len(pairs), 1000), "pairs_truncated": len(pairs) > 1000,
            "pairs": pairs[:1000],
            "interpretation": "Paired workflow evidence only. A single pair is weak evidence; repeat each case and keep provider/model, task, hardware, sampling settings and rubric constant. This does not measure or change model intelligence.",
            "privacy": "Only benchmark metadata is stored; prompts, completions, files, credentials and raw tool arguments are not stored.",
        }

    def select_route(
        self, *, suite_id: Any, objective: Any = "balanced", min_samples: Any = 3,
        min_cases: Any = 2, min_quality: Any = 75.0, min_success_rate: Any = 95.0,
        min_quality_lower_bound: Any = None, min_success_lower_bound: Any = None,
        max_latency_ms: Any = None, max_cost_usd: Any = None,
        allowed_providers: Any = None, allowed_models: Any = None,
    ) -> dict[str, Any]:
        """Choose only a measured NODO model that satisfies explicit quality/SLO gates.

        The result is a routing recommendation for the connected host. This service
        never invokes a provider or dispatches an inference request.
        """
        suite = _identifier(suite_id, "suite_id")
        if not isinstance(objective, str) or objective not in self.OBJECTIVES:
            raise PerformanceLabError("objective must be balanced, quality, speed or cost.")
        minimum = _integer(min_samples, "min_samples", 1, 100)
        case_minimum = _integer(min_cases, "min_cases", 1, 100)
        quality_floor = _number(min_quality, "min_quality", 0, 100)
        success_floor = _number(min_success_rate, "min_success_rate", 0, 100)
        quality_lcb_floor = _number(min_quality_lower_bound, "min_quality_lower_bound", 0, 100, allow_none=True)
        success_lcb_floor = _number(min_success_lower_bound, "min_success_lower_bound", 0, 100, allow_none=True)
        latency_ceiling = _number(max_latency_ms, "max_latency_ms", 0.001, 86_400_000, allow_none=True)
        cost_ceiling = _number(max_cost_usd, "max_cost_usd", 0, 1_000_000, allow_none=True)

        def _allowlist(values: Any, label: str) -> set[str] | None:
            if values is None:
                return None
            if not isinstance(values, list) or not 1 <= len(values) <= 50:
                raise PerformanceLabError(f"{label} must contain 1-50 labels when supplied.")
            cleaned = [_label(value, label) for value in values]
            if len(cleaned) != len(set(cleaned)):
                raise PerformanceLabError(f"{label} contains duplicates.")
            return set(cleaned)

        provider_filter = _allowlist(allowed_providers, "allowed_providers")
        model_filter = _allowlist(allowed_models, "allowed_models")
        rows = [row for row in self._rows(suite) if row["condition"] == "nodo"]
        grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            if provider_filter is not None and row["provider"] not in provider_filter:
                continue
            if model_filter is not None and row["model"] not in model_filter:
                continue
            grouped[(row["provider"], row["model"])].append(row)

        eligible: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        for (provider_name, model_name), samples in grouped.items():
            latencies = [float(item["elapsed_ms"]) for item in samples]
            qualities = [float(item["quality_score"]) for item in samples]
            costs = [float(item["cost_usd"]) for item in samples if item["cost_usd"] is not None]
            success_rate = round(sum(int(item["success"]) for item in samples) / len(samples) * 100, 2)
            success_count = sum(int(item["success"]) for item in samples)
            success_lcb = self._wilson_lower_bound(success_count, len(samples))
            case_coverage = len({item["case_id"] for item in samples})
            quality_ci = self._bootstrap_median_ci(
                qualities,
                seed_material=f"route|{suite}|{provider_name}|{model_name}|quality",
            )
            latency_ci = self._bootstrap_median_ci(
                latencies,
                seed_material=f"route|{suite}|{provider_name}|{model_name}|latency",
            )
            candidate = {
                "provider": provider_name, "model": model_name, "samples": len(samples),
                "case_coverage": case_coverage, "median_quality": self._median(qualities),
                "success_rate_percent": success_rate, "median_latency_ms": self._median(latencies),
                "median_cost_usd": self._median(costs), "cost_samples": len(costs),
                "success_rate_wilson_lower_95_percent": success_lcb,
                "median_quality_ci_95": quality_ci,
                "median_latency_ci_95": latency_ci,
            }
            reasons: list[str] = []
            if len(samples) < minimum:
                reasons.append("insufficient_samples")
            if case_coverage < case_minimum:
                reasons.append("insufficient_case_coverage")
            if candidate["median_quality"] < quality_floor:
                reasons.append("quality_below_minimum")
            if success_rate < success_floor:
                reasons.append("success_rate_below_minimum")
            if success_lcb_floor is not None and success_lcb < success_lcb_floor:
                reasons.append("success_rate_lower_bound_below_minimum")
            if quality_lcb_floor is not None:
                if not quality_ci.get("available"):
                    reasons.append("insufficient_quality_confidence_samples")
                elif quality_ci["lower"] < quality_lcb_floor:
                    reasons.append("quality_lower_bound_below_minimum")
            if latency_ceiling is not None and candidate["median_latency_ms"] > latency_ceiling:
                reasons.append("latency_over_limit")
            if cost_ceiling is not None and (candidate["median_cost_usd"] is None or candidate["median_cost_usd"] > cost_ceiling):
                reasons.append("cost_missing_or_over_limit")
            if objective == "cost" and len(costs) < minimum:
                reasons.append("insufficient_cost_samples")
            if reasons:
                rejected.append({**candidate, "rejection_reasons": reasons})
            else:
                if len(samples) >= 10 and case_coverage >= 5:
                    confidence = "high"
                elif len(samples) >= 5 and case_coverage >= 3:
                    confidence = "medium"
                else:
                    confidence = "low"
                eligible.append({**candidate, "confidence": confidence})

        if objective == "quality":
            eligible.sort(key=lambda item: (-item["median_quality"], -item["success_rate_percent"], item["median_latency_ms"], item["provider"].casefold(), item["model"].casefold()))
        elif objective == "speed":
            eligible.sort(key=lambda item: (item["median_latency_ms"], -item["median_quality"], -item["success_rate_percent"], item["provider"].casefold(), item["model"].casefold()))
        elif objective == "cost":
            eligible.sort(key=lambda item: (item["median_cost_usd"], -item["median_quality"], item["median_latency_ms"], item["provider"].casefold(), item["model"].casefold()))
        else:
            # Quality and success are hard gates and ordering priorities; latency/cost
            # break ties rather than being hidden in an arbitrary weighted score.
            eligible.sort(key=lambda item: (-item["median_quality"], -item["success_rate_percent"], item["median_latency_ms"], item["median_cost_usd"] if item["median_cost_usd"] is not None else float("inf"), item["provider"].casefold(), item["model"].casefold()))

        selected = eligible[0] if eligible else None
        fallback = eligible[1] if len(eligible) > 1 else None
        return {
            "schema": "nodo.performance-lab.route.v1",
            "status": "route_available" if selected else "no_eligible_candidate",
            "suite_id": suite, "objective": objective,
            "gates": {
                "min_samples": minimum, "min_cases": case_minimum,
                "min_quality": quality_floor, "min_success_rate_percent": success_floor,
                "min_quality_lower_bound": quality_lcb_floor,
                "min_success_lower_bound_percent": success_lcb_floor,
                "max_latency_ms": latency_ceiling, "max_cost_usd": cost_ceiling,
                "allowed_providers": sorted(provider_filter) if provider_filter is not None else None,
                "allowed_models": sorted(model_filter) if model_filter is not None else None,
            },
            "selected": selected, "fallback": fallback,
            "eligible_candidates": len(eligible),
            "rejected_candidates": rejected[:100],
            "rejected_candidates_truncated": len(rejected) > 100,
            "dispatch": {"performed": False, "next_step": "The connected host must dispatch the selected provider/model and record its actual result."},
            "warning": "Routing is based only on submitted NODO benchmark metadata for this suite. It is not universal model ranking and does not call a provider.",
        }

    def recommend(self, *, suite_id: Any, objective: Any = "balanced", min_samples: Any = 3) -> dict[str, Any]:
        suite = _identifier(suite_id, "suite_id")
        if not isinstance(objective, str) or objective not in self.OBJECTIVES:
            raise PerformanceLabError("objective must be balanced, quality, speed or cost.")
        minimum = _integer(min_samples, "min_samples", 1, 100)
        rows = [row for row in self._rows(suite) if row["condition"] == "nodo"]
        aggregates: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            aggregates[(row["provider"], row["model"])].append(row)
        candidates = []
        for (provider_name, model_name), samples in aggregates.items():
            if len(samples) < minimum:
                continue
            elapsed = [float(item["elapsed_ms"]) for item in samples]
            quality = [float(item["quality_score"]) for item in samples]
            costs = [float(item["cost_usd"]) for item in samples if item["cost_usd"] is not None]
            token_counts = [int(item["input_tokens"] + item["output_tokens"]) for item in samples if item["input_tokens"] is not None and item["output_tokens"] is not None]
            candidates.append({
                "provider": provider_name, "model": model_name, "samples": len(samples),
                "median_quality": self._median(quality), "success_rate_percent": round(sum(int(item["success"]) for item in samples) / len(samples) * 100, 2),
                "median_elapsed_ms": self._median(elapsed), "median_cost_usd": self._median(costs),
                "median_total_tokens": self._median([float(value) for value in token_counts]),
                "cost_samples": len(costs), "case_coverage": len({item["case_id"] for item in samples}),
            })
        if objective == "quality":
            candidates.sort(key=lambda item: (-item["median_quality"], -item["success_rate_percent"], item["median_elapsed_ms"]))
        elif objective == "speed":
            candidates.sort(key=lambda item: (item["median_elapsed_ms"], -item["median_quality"], -item["success_rate_percent"]))
        elif objective == "cost":
            candidates = [item for item in candidates if item["median_cost_usd"] is not None and item["cost_samples"] >= minimum]
            candidates.sort(key=lambda item: (item["median_cost_usd"], -item["median_quality"], item["median_elapsed_ms"]))
        else:
            # Quality/success dominate; speed and cost break near ties. Avoid a fake universal score.
            candidates.sort(key=lambda item: (-item["median_quality"], -item["success_rate_percent"], item["median_elapsed_ms"], item["median_cost_usd"] if item["median_cost_usd"] is not None else float("inf")))
        return {
            "schema": "nodo.performance-lab.recommendation.v1", "suite_id": suite,
            "objective": objective, "minimum_samples_per_candidate": minimum,
            "candidates": candidates, "recommended": candidates[0] if candidates else None,
            "warning": "Recommendations are descriptive of submitted runs, not proof of general model superiority. Use identical cases and blinded quality scoring; validate across several task categories.",
        }
