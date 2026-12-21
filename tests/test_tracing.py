"""Tests for trace completeness, schema compliance, and strict JSON validity."""

from __future__ import annotations

import json
import math
from pathlib import Path
import tempfile
import unittest

from agentbox.tracing import JsonTraceEmitter, VALID_DECISIONS, VALID_STATUSES


class TestTracing(unittest.TestCase):
    def test_trace_schema_and_atomic_json_write(self) -> None:
        emitter = JsonTraceEmitter(run_id="trace-1", task="Read notes")
        emitter.emit_llm("Thinking...")
        emitter.emit_tool_call("read_file", {"path": "notes.txt"})
        emitter.emit_policy_decision("allowed", "Permitted by policy.")
        emitter.emit_tool_result("Meeting notes\nLine 2\x00weird bytes")
        final = emitter.finalize("completed", metadata={"budget": {"tool_calls_used": 1}})

        self.assertIn(final["status"], VALID_STATUSES)
        self.assertEqual(len(final["steps"]), 4)
        self.assertEqual([s["step"] for s in final["steps"]], [1, 2, 3, 4])
        self.assertEqual(final["steps"][0]["type"], "llm")
        self.assertEqual(final["steps"][1]["type"], "tool_call")
        self.assertEqual(final["steps"][2]["type"], "policy_decision")
        self.assertIn(final["steps"][2]["decision"], VALID_DECISIONS)
        self.assertEqual(final["steps"][3]["type"], "tool_result")

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "sub" / "trace.json"
            emitter.write_json(out_path)
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["status"], "completed")
            self.assertEqual(len(loaded["steps"]), 4)

    def test_trace_sanitizes_unusual_values_for_strict_json(self) -> None:
        emitter = JsonTraceEmitter(run_id="trace-2", task="Weird outputs")
        emitter.emit_tool_call(
            "custom",
            {"bytes": b"\xff\xfehello", "nan": math.nan, "inf": math.inf, "obj": object()},
        )
        emitter.emit_event("custom_ext", {"note": "extension payload"})
        emitter.finalize("completed")
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "trace.json"
            emitter.write_json(out_path)
            raw = out_path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
            self.assertEqual(parsed["status"], "completed")
            self.assertEqual(parsed["steps"][1]["type"], "custom_ext")

    def test_invalid_status_or_decision_rejected(self) -> None:
        emitter = JsonTraceEmitter(run_id="trace-3", task="Invalid")
        with self.assertRaises(ValueError):
            emitter.emit_policy_decision("maybe", "invalid")
        with self.assertRaises(ValueError):
            emitter.finalize("unknown_status")


if __name__ == "__main__":
    unittest.main()
