from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nodo_edge.agent_swarm import AgentSwarmService
from nodo_edge.intelligence_core import IntelligenceCoreError, NODOIntelligenceCore
from nodo_edge.security import Principal
from nodo_edge.storage import Store
from nodo_edge.tools import ToolService


class IntelligenceCoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.core = NODOIntelligenceCore()
        self.swarm = AgentSwarmService(Path(self.temp.name) / "swarm.db")
        self.owner = "agent:intelligence-owner"

    def tearDown(self):
        self.temp.cleanup()

    def test_auto_profile_detects_web_and_creates_reviewable_dependency_plan(self):
        plan = self.core.plan("Build an accessible website dashboard with a secure API and automated tests.")
        self.assertEqual("web", plan["profile"])
        self.assertGreaterEqual(plan["task_count"], 5)
        self.assertEqual(["architecture", "frontend", "backend", "security", "bug_hunt", "qa"], plan["execution_order_keys"])
        self.assertEqual([], plan["tasks"][0]["depends_on"])
        by_key = {task["key"]: task for task in plan["tasks"]}
        self.assertEqual(["architecture"], by_key["frontend"]["depends_on"])
        self.assertEqual(["architecture"], by_key["backend"]["depends_on"])
        self.assertEqual(["backend"], by_key["security"]["depends_on"])
        self.assertEqual(["frontend"], by_key["bug_hunt"]["depends_on"])
        self.assertEqual(["security", "bug_hunt"], by_key["qa"]["depends_on"])
        self.assertEqual([["architecture"], ["frontend", "backend"], ["security", "bug_hunt"], ["qa"]], plan["execution_batches"])
        self.assertEqual(2, plan["max_parallel_tasks"])
        self.assertEqual("deterministic_heuristics_no_model_inference", plan["governance"]["planning"])
        self.assertFalse(plan["governance"]["automatic_publication_or_deployment"])

    def test_auto_profile_detects_game_mod_graphics_and_security_domains(self):
        self.assertEqual("game3d", self.core.plan("Build a 3D game world with materials and LODs.")["profile"])
        self.assertEqual("game2d", self.core.plan("Create a 2D platformer game with sprites and levels.")["profile"])
        self.assertEqual("modding", self.core.plan("Create a mod for a racing video game with custom assets.")["profile"])
        self.assertEqual("crafting_and_building", self.core.plan("Create a Crafting and Building mod addon.")["profile"])
        self.assertEqual("graphics_production", self.core.plan("Produce realistic PBR materials, lighting and final renders.")["profile"])
        self.assertEqual("3d_asset", self.core.plan("Create a detailed 3D character model with a clean mesh.")["profile"])
        self.assertEqual("security_audit", self.core.plan("Perform a security vulnerability audit of authentication and API permissions.")["profile"])
        self.assertEqual("web", self.core.plan("Build an author onboarding dashboard for a website.")["profile"])
        self.assertEqual("general", self.core.plan("Build a basic game project with a simple loop and menu.")["profile"])

    def test_all_profiles_produce_valid_acyclic_execution_batches(self):
        profiles = (
            "general", "web", "game2d", "game3d", "3d_asset",
            "graphics_production", "modding", "crafting_and_building",
            "cinematic_story", "security_audit",
        )
        for profile in profiles:
            with self.subTest(profile=profile):
                plan = self.core.plan(f"Deliver a complete {profile} project with tests and documented acceptance criteria.", profile=profile)
                keys = {task["key"] for task in plan["tasks"]}
                self.assertEqual(keys, set(plan["execution_order_keys"]))
                self.assertEqual(keys, {key for batch in plan["execution_batches"] for key in batch})
                self.assertTrue(all(set(task["depends_on"]).issubset(keys) for task in plan["tasks"]))
                self.assertEqual(max(len(batch) for batch in plan["execution_batches"]), plan["max_parallel_tasks"])

    def test_missing_team_roles_rewire_dependencies_without_dangling_references(self):
        plan = self.core.plan(
            "Build an accessible website dashboard with a secure API and automated tests.",
            profile="web",
            available_roles=["architect", "frontend", "bug_hunter", "qa_tester"],
        )
        keys = {task["key"] for task in plan["tasks"]}
        self.assertNotIn("backend", keys)
        self.assertEqual(["frontend"], next(task for task in plan["tasks"] if task["key"] == "bug_hunt")["depends_on"])
        qa = next(task for task in plan["tasks"] if task["key"] == "qa")
        self.assertEqual(["architecture", "bug_hunt"], qa["depends_on"])
        self.assertTrue(all(set(task["depends_on"]).issubset(keys) for task in plan["tasks"]))

    def test_plan_selects_least_loaded_compatible_specialist_with_stable_ties(self):
        goal = "Build an accessible website dashboard with a secure API and automated tests."
        plan = self.core.plan(goal, "web", role_load={"frontend": 12, "ui_ux": 1})
        frontend = next(task for task in plan["tasks"] if task["key"] == "frontend")
        self.assertEqual("ui_ux", frontend["role"])
        self.assertEqual("least_observed_load_then_catalog_order_with_role_reuse_only_when_needed", plan["role_selection_strategy"])
        self.assertEqual({"frontend": 12, "ui_ux": 1}, plan["role_load_considered"])

    def test_plan_uses_reviewed_outcomes_only_after_minimum_sample(self):
        goal = "Build an accessible website dashboard with a secure API and automated tests."
        plan = self.core.plan(
            goal,
            "web",
            role_load={"frontend": 0, "ui_ux": 0},
            role_performance={
                "frontend": {"review_samples": 3, "rework_rate": 1.0},
                "ui_ux": {"review_samples": 1, "rework_rate": 0.0},
            },
        )
        frontend = next(task for task in plan["tasks"] if task["key"] == "frontend")
        self.assertEqual("ui_ux", frontend["role"])
        self.assertIn("reviewed_rework_rate", plan["role_selection_strategy"])
        self.assertEqual("insufficient_sample", plan["role_performance_considered"]["ui_ux"]["confidence"])

    def test_plan_rejects_invalid_review_performance_values(self):
        with self.assertRaises(IntelligenceCoreError):
            self.core.plan("Build a useful web dashboard with tests.", "web", role_performance={"frontend": {"review_samples": True, "rework_rate": 0.2}})
        with self.assertRaises(IntelligenceCoreError):
            self.core.plan("Build a useful web dashboard with tests.", "web", role_performance={"frontend": {"review_samples": 3, "rework_rate": 1.5}})

    def test_plan_rejects_invalid_role_load_values(self):
        with self.assertRaises(IntelligenceCoreError):
            self.core.plan("Build a useful web dashboard with tests.", "web", role_load={"frontend": True})
        with self.assertRaises(IntelligenceCoreError):
            self.core.plan("Build a useful web dashboard with tests.", "web", role_load={"unknown-specialist": 2})

    def test_plan_is_bounded_and_rejects_secrets_and_unknown_roles(self):
        with self.assertRaises(IntelligenceCoreError):
            self.core.plan("Build a site using api_key=sk-" + "abcdefghijklmnopqrstuvwxyz" + "123456 now")
        with self.assertRaises(IntelligenceCoreError):
            self.core.plan("Build a useful thing for the team", profile="unknown")
        with self.assertRaises(IntelligenceCoreError):
            self.core.plan("Build a useful thing for the team", max_tasks=99)
        with self.assertRaises(IntelligenceCoreError):
            self.core.plan("Build a useful thing for the team", available_roles=["not-a-role"])

if __name__ == "__main__":
    unittest.main()
