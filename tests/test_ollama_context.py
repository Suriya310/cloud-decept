"""Ollama provider: explicit context window, output cap and truncation guards.

Without num_ctx the Ollama daemon (0.5.x) used a 2048-token context and
silently truncated real analysis prompts (2.2k-5.4k tokens), dropping the
system instructions. The provider now sends num_ctx/num_predict, refuses
prompts that cannot fit, and discards output when the context was exhausted.
"""
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.api.llm_providers.ollama_provider import (  # noqa: E402
    DEFAULT_OLLAMA_NUM_CTX,
    DEFAULT_OLLAMA_NUM_PREDICT,
    OllamaConfig,
    OllamaContextOverflowError,
    OllamaOutputLimitError,
    OllamaProvider,
)


def _resp(payload):
    r = MagicMock()
    r.status = 200
    r.read.return_value = json.dumps(payload).encode("utf-8")
    cm = MagicMock()
    cm.__enter__.return_value = r
    return cm


class TestOllamaConfigEnv(unittest.TestCase):
    def test_defaults(self):
        with patch.dict(os.environ, {}, clear=True):
            cfg = OllamaConfig.from_env()
        self.assertEqual(cfg.num_ctx, DEFAULT_OLLAMA_NUM_CTX)
        self.assertEqual(cfg.num_predict, DEFAULT_OLLAMA_NUM_PREDICT)
        self.assertEqual(cfg.timeout_seconds, 30.0)

    def test_env_overrides(self):
        env = {"OLLAMA_NUM_CTX": "4096", "OLLAMA_NUM_PREDICT": "256", "OLLAMA_TIMEOUT_SECONDS": "600"}
        with patch.dict(os.environ, env, clear=True):
            cfg = OllamaConfig.from_env()
        self.assertEqual((cfg.num_ctx, cfg.num_predict, cfg.timeout_seconds), (4096, 256, 600.0))

    def test_invalid_values_fall_back(self):
        for env in ({"OLLAMA_NUM_CTX": "abc"}, {"OLLAMA_NUM_CTX": "0"}, {"OLLAMA_NUM_PREDICT": "-5"}):
            with patch.dict(os.environ, env, clear=True):
                cfg = OllamaConfig.from_env()
            self.assertEqual((cfg.num_ctx, cfg.num_predict), (DEFAULT_OLLAMA_NUM_CTX, DEFAULT_OLLAMA_NUM_PREDICT))

    def test_predict_not_below_ctx_falls_back(self):
        with patch.dict(os.environ, {"OLLAMA_NUM_CTX": "512", "OLLAMA_NUM_PREDICT": "512"}, clear=True):
            cfg = OllamaConfig.from_env()
        self.assertEqual((cfg.num_ctx, cfg.num_predict), (DEFAULT_OLLAMA_NUM_CTX, DEFAULT_OLLAMA_NUM_PREDICT))


class TestOllamaGenerateGuards(unittest.TestCase):
    def setUp(self):
        self.provider = OllamaProvider(config=OllamaConfig(base_url="http://x:11434", model="m", num_ctx=2048, num_predict=256))

    def test_request_sends_num_ctx_and_num_predict(self):
        captured = {}

        def fake_urlopen(req, timeout=None):
            captured["body"] = json.loads(req.data.decode("utf-8"))
            captured["timeout"] = timeout
            return _resp({"response": '{"a": 1}', "prompt_eval_count": 100, "eval_count": 20})

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            data, _ = self.provider.generate_json_sync("sys", "user")
        self.assertEqual(data, {"a": 1})
        opts = captured["body"]["options"]
        self.assertEqual(opts["num_ctx"], 2048)
        self.assertEqual(opts["num_predict"], 256)
        self.assertIn("temperature", opts)

    def test_oversized_prompt_refused_without_request(self):
        big = "x" * int((2048 - 256) * 2.4 + 100)
        with patch("urllib.request.urlopen") as op:
            with self.assertRaises(OllamaContextOverflowError) as ctx:
                self.provider.generate_json_sync("sys", big)
        op.assert_not_called()
        self.assertIn("too large", str(ctx.exception))

    def test_prompt_just_within_budget_is_sent(self):
        fits = "x" * (int((2048 - 256) * 2.4) - 10)
        with patch("urllib.request.urlopen", return_value=_resp({"response": '{"a": 1}', "prompt_eval_count": 1500, "eval_count": 50})) as op:
            self.provider.generate_json_sync("", fits)
        op.assert_called_once()

    def test_output_discarded_when_prompt_filled_budget(self):
        payload = {"response": '{"a": 1}', "prompt_eval_count": 1792, "eval_count": 10}
        with patch("urllib.request.urlopen", return_value=_resp(payload)):
            with self.assertRaises(OllamaContextOverflowError):
                self.provider.generate_json_sync("sys", "user")

    def test_output_discarded_when_context_exhausted(self):
        payload = {"response": '{"a": 1}', "prompt_eval_count": 1700, "eval_count": 348}
        with patch("urllib.request.urlopen", return_value=_resp(payload)):
            with self.assertRaises(OllamaContextOverflowError):
                self.provider.generate_json_sync("sys", "user")

    def test_overflow_is_value_error_for_executor_fallback(self):
        self.assertTrue(issubclass(OllamaContextOverflowError, ValueError))
        self.assertTrue(issubclass(OllamaOutputLimitError, ValueError))

    def test_output_cap_reported_explicitly(self):
        # Truncated JSON (as seen live) must raise the output-limit error, not a decode error
        payload = {"response": '{"a": 1, ', "prompt_eval_count": 500, "eval_count": 256, "done_reason": "length"}
        with patch("urllib.request.urlopen", return_value=_resp(payload)):
            with self.assertRaises(OllamaOutputLimitError) as ctx:
                self.provider.generate_json_sync("sys", "user")
        self.assertIn("num_predict=256", str(ctx.exception))

    def test_done_reason_length_alone_triggers_output_cap(self):
        payload = {"response": '{"a": 1}', "prompt_eval_count": 500, "eval_count": 100, "done_reason": "length"}
        with patch("urllib.request.urlopen", return_value=_resp(payload)):
            with self.assertRaises(OllamaOutputLimitError):
                self.provider.generate_json_sync("sys", "user")

    def test_normal_stop_accepted(self):
        payload = {"response": '{"a": 1}', "prompt_eval_count": 500, "eval_count": 100, "done_reason": "stop"}
        with patch("urllib.request.urlopen", return_value=_resp(payload)):
            data, _ = self.provider.generate_json_sync("sys", "user")
        self.assertEqual(data, {"a": 1})


if __name__ == "__main__":
    unittest.main()
