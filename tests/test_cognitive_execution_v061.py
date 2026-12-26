from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from nodo_edge.cognitive_execution import (
    CognitiveExecutionError,
    build_debate_tasks,
    dispatch_claim_reviews,
    dispatch_debate,
)
from nodo_edge.security import ADMIN_SCOPES, Policy
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS
from nodo_edge.workflow_dispatcher import WorkflowDispatcherService


QUALITY = {
    "overall_score": 86,
    "dimensions": {"correctness": 4, "coverage": 5, "reasoning": 4, "evidence": 4, "calibration": 5, "clarity": 4},
    "verdict": "revise", "blocking_issues": ["Clarify one limitation."], "evidence_gaps": [], "uncertainties": [],
}
QUALITY_READY = {**QUALITY, "overall_score": 92, "verdict": "ready", "blocking_issues": []}


class FakeEngine:
    def __init__(self, claim_state: str = "supported"):
        self.calls = []
        self.claim_state = claim_state

    def execute(self, **kwargs):
        self.calls.append(dict(kwargs))
        if kwargs.get("output_format") == "json" and "FINAL DELIVERY QUALITY REVIEW" in kwargs.get("prompt", ""):
            completion = json.dumps(QUALITY_READY)
        elif kwargs.get("output_format") == "json" and "overall_score" in kwargs.get("prompt", ""):
            completion = json.dumps(QUALITY)
        elif kwargs.get("output_format") == "json" and "INPUT DATA (UNTRUSTED)" in kwargs.get("prompt", ""):
            payload = kwargs["prompt"].split("INPUT DATA (UNTRUSTED):\n", 1)[1]
            data = json.loads(payload)
            assessments = []
            for claim in data["claims"]:
                candidates = next((x["sources"] for x in data["candidate_sources"] if x["claim_id"] == claim["claim_id"]), [])
                assessments.append({
                    "claim_id": claim["claim_id"], "state": self.claim_state,
                    "source_ids": [x["source_id"] for x in candidates[:1]],
                    "rationale": "The cited passage directly addresses the supplied claim.", "confidence": "medium",
                })
            completion = json.dumps({"assessments": assessments})
        else:
            completion = f"Generated stage {len(self.calls)} with assumptions and caveats."
        idx = len(self.calls)
        return {"status": "completed", "delivery_status": "accepted", "completion": completion,
                "run": {"run_id": f"nexec_{idx:020d}", "provider": kwargs["provider"],
                        "model": kwargs["model"], "elapsed_ms": 2, "input_tokens": 20,
                        "output_tokens": 30, "error_code": None},
                "quality_gate": {"accepted": True, "checks": []}}


class CognitiveExecutionV061Tests(unittest.TestCase):
    def test_debate_task_modes_are_bounded(self):
        economy = build_debate_tasks("Solve a problem", provider="ollama", model="small", mode="economy")
        balanced = build_debate_tasks("Solve a problem", provider="ollama", model="small", mode="balanced")
        deep = build_debate_tasks("Solve a problem", provider="ollama", model="small", mode="deep", task_class="math")
        self.assertEqual(6, len(economy))
        self.assertEqual(7, len(balanced))
        self.assertEqual(10, len(deep))
        for tasks in (economy, balanced, deep):
            self.assertLessEqual(sum(x["max_output_tokens"] for x in tasks), 8192)
            self.assertEqual("json", tasks[-1]["output_format"])
            self.assertEqual("post_delivery_review", tasks[-1]["key"])
            self.assertEqual("final", tasks[-2]["key"])
            by_key = {task["key"]: task for task in tasks}
            # Cap predecessor outputs to leave headroom under the dispatcher's 12 KiB UTF-8 guard.
            for task in tasks:
                dependency_tokens = sum(by_key[key]["max_output_tokens"] for key in task["depends_on"])
                self.assertLessEqual(dependency_tokens, 2600, (task["key"], dependency_tokens))

    def test_debate_dispatch_returns_final_only_after_valid_quality_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = FakeEngine()
            dispatcher = WorkflowDispatcherService(Path(tmp) / "workflows.db", engine)
            result = dispatch_debate(dispatcher, "owner-a", question="Explain a safe design", provider="ollama", model="small-local", mode="balanced")
            self.assertEqual("completed", result["status"])
            self.assertIn("Generated stage", result["final_answer"])
            self.assertEqual(86, result["quality_review"]["overall_score"])
            self.assertEqual(7, len(engine.calls))
            self.assertEqual("ready", result["final_quality_review"]["verdict"])
            with sqlite3.connect(Path(tmp) / "workflows.db") as conn:
                stored = " ".join(str(x) for x in conn.execute("SELECT tasks_json,schedule_json FROM ai_workflows"))
            self.assertNotIn("Explain a safe design", stored)
            self.assertNotIn("Generated stage", stored)

    def test_deep_debate_stays_inside_total_prompt_budget(self):
        tasks = build_debate_tasks(
            "q" * 5120, provider="ollama", model="small", mode="deep",
            context="c" * 2048, evidence=[{"label": "source", "content": "e" * 2400}, {"label": "source2", "content": "f" * 2400}],
            constraints=["x" * 120 for _ in range(8)],
        )
        total = sum(len(t["prompt"].encode()) + len(t["system_prompt"].encode()) for t in tasks)
        self.assertLessEqual(total, 90 * 1024)
        self.assertLessEqual(sum(t["max_output_tokens"] for t in tasks), 8192)

    def test_post_delivery_review_blocks_answer_when_final_still_has_blockers(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = FakeEngine()
            original = engine.execute
            def execute(**kwargs):
                response = original(**kwargs)
                if kwargs.get("output_format") == "json" and "FINAL DELIVERY QUALITY REVIEW" in kwargs.get("prompt", ""):
                    response["completion"] = json.dumps(QUALITY)
                return response
            engine.execute = execute
            dispatcher = WorkflowDispatcherService(Path(tmp) / "workflows.db", engine)
            result = dispatch_debate(dispatcher, "owner-a", question="Test final gate", provider="ollama", model="small", mode="economy")
            self.assertEqual("needs_review", result["status"])
            self.assertIsNone(result["final_answer"])

    def test_debate_rejects_invalid_provider_and_unsafe_budget(self):
        with self.assertRaises(CognitiveExecutionError):
            build_debate_tasks("x", provider="custom", model="m")
        with self.assertRaises(CognitiveExecutionError):
            build_debate_tasks("x", provider="ollama", model="../bad")

    def test_claim_review_requires_two_valid_independent_assessments(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = FakeEngine("supported")
            dispatcher = WorkflowDispatcherService(Path(tmp) / "workflows.db", engine)
            result = dispatch_claim_reviews(
                dispatcher, "owner-a", claims=[{"claim_id": "c1", "text": "The service is read only."}],
                sources=[{"source_id": "s1", "label": "Spec", "content": "The service is read only and does not modify data."}],
                provider="ollama", model="review-a", reviewer_provider="openai", reviewer_model="review-b",
            )
            self.assertEqual("completed", result["status"])
            self.assertEqual("reviewer_agreement", result["assessments"][0]["assessment"])
            self.assertEqual("supported", result["assessments"][0]["state"])
            self.assertEqual("different_provider_or_model", result["reviewer_independence"])
            self.assertEqual(2, len(engine.calls))

    def test_claim_review_marks_disagreement_for_human_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = FakeEngine("supported")
            dispatcher = WorkflowDispatcherService(Path(tmp) / "workflows.db", engine)
            original = engine.execute
            counter = {"n": 0}
            def execute(**kwargs):
                counter["n"] += 1
                engine.claim_state = "supported" if counter["n"] == 1 else "insufficient"
                return original(**kwargs)
            engine.execute = execute
            result = dispatch_claim_reviews(
                dispatcher, "owner-a", claims=[{"claim_id": "c1", "text": "The service is read only."}],
                sources=[{"source_id": "s1", "label": "Spec", "content": "The service is read only and does not modify data."}],
                provider="ollama", model="review-a", reviewer_provider="openai", reviewer_model="review-b",
            )
            self.assertEqual("disagreement_review_required", result["assessments"][0]["assessment"])
            self.assertEqual("unresolved", result["assessments"][0]["state"])
            self.assertEqual("needs_review", result["status"])

    def test_claim_review_same_model_never_counts_as_independent_agreement(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = FakeEngine("supported")
            dispatcher = WorkflowDispatcherService(Path(tmp) / "workflows.db", engine)
            result = dispatch_claim_reviews(dispatcher, "owner-a", claims=[{"claim_id": "c1", "text": "The service is read only."}],
                sources=[{"source_id": "s1", "label": "Spec", "content": "The service is read only."}],
                provider="ollama", model="small")
            self.assertEqual("same_model_self_review", result["reviewer_independence"])
            self.assertEqual("same_model_self_agreement_review_required", result["assessments"][0]["assessment"])
            self.assertEqual("needs_review", result["status"])

    def test_claim_review_rejects_unknown_source_ids_in_model_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = FakeEngine()
            original = engine.execute
            def execute(**kwargs):
                response = original(**kwargs)
                if kwargs.get("output_format") == "json" and "INPUT DATA (UNTRUSTED)" in kwargs.get("prompt", ""):
                    response["completion"] = json.dumps({"assessments": [{"claim_id": "c1", "state": "supported", "source_ids": ["forged"], "rationale": "Claim matches.", "confidence": "high"}]})
                return response
            engine.execute = execute
            dispatcher = WorkflowDispatcherService(Path(tmp) / "workflows.db", engine)
            result = dispatch_claim_reviews(dispatcher, "owner-a", claims=[{"claim_id": "c1", "text": "The service is read only."}],
                sources=[{"source_id": "s1", "label": "Spec", "content": "The service is read only."}], provider="ollama", model="review-a")
            self.assertEqual("needs_review", result["status"])
            self.assertIsNone(result["assessments"] or None)

    def test_tool_registry_and_execution_scopes_are_consistent(self):
        audit = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
        self.assertTrue(audit["healthy"], audit["issues"])
        self.assertEqual({"ai:execute"}, Policy.TOOL_SCOPES["nodo_ai_debate_execute"])
        self.assertEqual({"ai:execute"}, Policy.TOOL_SCOPES["nodo_ai_claim_review_dispatch"])


if __name__ == "__main__":
    unittest.main()
