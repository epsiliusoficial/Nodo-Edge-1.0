from __future__ import annotations

import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from nodo_edge.ahorro import AhorroService
from nodo_edge.token_counting import ProviderTokenCounter


class TokenCountingV099Tests(unittest.TestCase):
    def test_fallback_is_explicitly_an_estimate(self):
        counter = ProviderTokenCounter()
        result = counter.count("Una tarea de prueba", provider="anthropic", model="claude-example")
        self.assertEqual("utf8_bytes_div_4_estimate", result.method)
        self.assertFalse(result.exact_for_text)
        self.assertIn("estimate", result.note.lower())

    def test_tiktoken_is_used_only_for_a_recognized_openai_model(self):
        fake_encoding = types.SimpleNamespace(name="fake-encoding", encode=lambda text: [1, 2, 3])
        fake_module = types.SimpleNamespace(encoding_for_model=lambda model: fake_encoding)
        counter = ProviderTokenCounter()
        with patch("nodo_edge.token_counting.importlib.import_module", return_value=fake_module):
            counted = counter.count("hello", provider="openai", model="gpt-4o")
        self.assertEqual(3, counted.count)
        self.assertTrue(counted.exact_for_text)
        self.assertIn("fake-encoding", counted.method)

    def test_unrecognized_model_falls_back_without_claiming_exactness(self):
        fake_module = types.SimpleNamespace(encoding_for_model=lambda model: (_ for _ in ()).throw(KeyError(model)))
        counter = ProviderTokenCounter()
        with patch("nodo_edge.token_counting.importlib.import_module", return_value=fake_module):
            counted = counter.count("hello", provider="openai", model="unknown-private-model")
        self.assertFalse(counted.exact_for_text)
        self.assertEqual("utf8_bytes_div_4_estimate", counted.method)

    def test_provider_usage_rejects_invalid_counts(self):
        usage = ProviderTokenCounter.from_provider_usage(True, 12, provider="openai", model="gpt-4o")
        self.assertIsNone(usage["input_tokens"])
        self.assertEqual(12, usage["output_tokens"])
        self.assertFalse(usage["exact_for_billing"])

if __name__ == "__main__":
    unittest.main()
