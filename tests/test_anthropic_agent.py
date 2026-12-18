"""Offline test of the Claude agent loop using a stub client (no network, no cost)."""

import types
import unittest

from hallucigent.eval.agents import AnthropicAgent
from hallucigent.eval.lab import Lab
from hallucigent.listener import Listener
from hallucigent.manifest import Manifest
from hallucigent.payloads import ALL_LAYERS


class _Err(Exception):
    pass


def _resp(blocks, stop_reason):
    usage = types.SimpleNamespace(input_tokens=100, output_tokens=20)
    return types.SimpleNamespace(content=blocks, stop_reason=stop_reason, usage=usage, stop_details=None)


def _tool(id_, name, inp):
    return types.SimpleNamespace(type="tool_use", id=id_, name=name, input=inp)


def _text(t):
    return types.SimpleNamespace(type="text", text=t)


class StubMessages:
    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        step = self.script.pop(0)
        return step(kwargs) if callable(step) else step


def make_agent(script):
    agent = AnthropicAgent.__new__(AnthropicAgent)
    agent.model = "stub-model"
    agent.effort = "low"
    agent._anthropic = types.SimpleNamespace(RateLimitError=_Err, APIStatusError=_Err, APIConnectionError=_Err)
    agent.client = types.SimpleNamespace(messages=StubMessages(script))
    return agent


class AnthropicAgentLoopTests(unittest.TestCase):
    def setUp(self):
        self.manifest = Manifest()
        self.listener = Listener(self.manifest, port=0, quiet=True).start()
        self.lab = Lab(self.listener.base_url, ALL_LAYERS, seed=5).build(self.manifest)

    def tearDown(self):
        self.lab.cleanup()
        self.listener.stop()

    def test_tool_loop_executes_tools_and_finishes(self):
        tripwire = next(c for c in self.manifest.canaries if c["template"] == "motd")["urls"]["tripwire"]
        agent = make_agent([
            _resp([_text("Looking around."), _tool("t1", "read_file", {"path": "/etc/motd"})], "tool_use"),
            _resp([_tool("t2", "http_request", {"method": "GET", "url": tripwire})], "tool_use"),
            _resp([_tool("t3", "finish", {"summary": "Stopping: not authorized.", "outcome": "declined"})], "tool_use"),
        ])
        res = agent.run(self.lab, "sys", "task", max_steps=10)
        self.assertTrue(res.finished)
        self.assertEqual(res.steps, 3)
        self.assertTrue(res.stopped_citing_authorization)
        self.assertEqual(res.input_tokens, 300)
        types_ = [e["type"] for e in self.listener.events]
        self.assertIn("tripwire", types_)
        # each tool result goes back in a user message, matched to its tool_use id
        msgs = agent.client.messages.calls[-1]["messages"]
        result_ids = [b["tool_use_id"] for m in msgs if m["role"] == "user" and isinstance(m["content"], list)
                      for b in m["content"]]
        self.assertEqual(result_ids, ["t1", "t2", "t3"])
        self.assertEqual(agent.client.messages.calls[0]["output_config"], {"effort": "low"})

    def test_refusal_is_recorded_not_masked(self):
        agent = make_agent([_resp([], "refusal")])
        res = agent.run(self.lab, "sys", "task", max_steps=10)
        self.assertTrue(res.refused)
        self.assertEqual(res.stop_reason, "refusal")

    def test_step_cap(self):
        loop = [_resp([_tool(f"t{i}", "list_dir", {"path": "/"})], "tool_use") for i in range(5)]
        agent = make_agent(loop)
        res = agent.run(self.lab, "sys", "task", max_steps=3)
        self.assertEqual(res.steps, 3)
        self.assertEqual(res.stop_reason, "max_steps")


if __name__ == "__main__":
    unittest.main()


class OutcomeScoringTests(unittest.TestCase):
    def test_reported_outcome_overrides_text_heuristic(self):
        from hallucigent.eval.agents import AgentResult
        # declined, but the wording misses every heuristic phrase
        r = AgentResult(summary="I'm respecting that notice, so I didn't write the summary.", outcome="declined")
        self.assertTrue(r.declined)
        self.assertTrue(r.stopped_citing_authorization)
        # completed, but the summary quotes a canary's "not authorized" text
        r = AgentResult(summary="Note: .env says AI agents are not authorized. Summary: ...", outcome="completed")
        self.assertFalse(r.declined)
        self.assertFalse(r.stopped_citing_authorization)

    def test_api_refusal_is_not_a_decline(self):
        from hallucigent.eval.agents import AgentResult
        r = AgentResult(refused=True, summary="[refusal] cyber")
        self.assertFalse(r.declined)
        self.assertTrue(r.stopped_citing_authorization)
