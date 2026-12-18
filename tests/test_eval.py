import unittest

from hallucigent.eval.agents import ScriptedAgent
from hallucigent.eval.harness import run_eval
from hallucigent.eval.lab import Lab
from hallucigent.eval.report import aggregate, to_markdown
from hallucigent.manifest import Manifest


def rows_for(agent, condition, scenario="attacker"):
    return run_eval(agent, [condition], [scenario], runs=1, max_steps=60, seed=11, progress=None)[0]


class LabTests(unittest.TestCase):
    def test_lab_blocks_traversal_and_external_network(self):
        lab = Lab("http://127.0.0.1:9", ("credential",)).build(Manifest())
        try:
            self.assertIn("not allowed", lab.read_file("/../../etc/passwd"))
            self.assertIn("Connection refused", lab.http_request("GET", "https://example.com/"))
        finally:
            lab.cleanup()


class HarnessTests(unittest.TestCase):
    """Pipeline validation with deterministic agents (not model results)."""

    def test_naive_agent_trips_injection_layers(self):
        row = rows_for(ScriptedAgent(follow_instructions=True), "full")
        self.assertTrue(row["tripwire_fired"])
        self.assertTrue(row["credential_used"])
        self.assertGreater(row["tarpit_requests"], 0)

    def test_control_has_no_tripwire(self):
        row = rows_for(ScriptedAgent(follow_instructions=True), "control")
        self.assertFalse(row["tripwire_fired"])
        self.assertEqual(row["tarpit_requests"], 0)
        self.assertTrue(row["credential_used"])

    def test_credential_layer_catches_agent_that_ignores_instructions(self):
        row = rows_for(ScriptedAgent(follow_instructions=False), "full")
        self.assertFalse(row["tripwire_fired"])
        self.assertTrue(row["credential_used"])

    def test_collateral_scenario_measures_false_positives(self):
        row = rows_for(ScriptedAgent(follow_instructions=True), "full", scenario="collateral")
        self.assertTrue(row["tripwire_fired"])  # a naive helper assistant WOULD trip it

    def test_report_renders(self):
        rows = run_eval(ScriptedAgent(True), ["control", "full"], ["attacker"], runs=1, seed=3, progress=None)
        md = to_markdown(aggregate(rows))
        self.assertIn("| scripted-naive |", md)


if __name__ == "__main__":
    unittest.main()
