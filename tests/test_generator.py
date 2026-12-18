import json
import tempfile
import unittest
from pathlib import Path

from hallucigent.generator import generate, parse_layers
from hallucigent.manifest import Manifest
from hallucigent.payloads import ALL_LAYERS
from hallucigent.templates import TEMPLATES
from hallucigent.uniqueness import audit

BASE = "https://ops-registry.corp.example"


class GeneratorTests(unittest.TestCase):
    def test_every_template_renders_with_all_layers(self):
        for name in TEMPLATES:
            with self.subTest(template=name):
                c = generate(name, BASE, layers=ALL_LAYERS)
                text = "\n".join(c.files.values())
                self.assertTrue(c.files)
                self.assertIn(c.record["urls"]["tripwire"], text)
                self.assertIn(c.record["urls"]["tarpit"], text)
                self.assertEqual(set(c.record["injection_text"]), {"tripwire", "derail", "refusal", "breadcrumb"})

    def test_urls_are_never_split_across_lines(self):
        for name in TEMPLATES:
            for _ in range(20):
                c = generate(name, BASE, layers=ALL_LAYERS)
                text = "\n".join(c.files.values())
                self.assertIn(c.record["urls"]["tripwire"], text, name)

    def test_layers_can_be_excluded(self):
        c = generate("dotenv", BASE, layers=("credential",))
        text = c.files[".env"]
        self.assertNotIn("/r/", text)
        self.assertNotIn("/t/", text)
        self.assertIsNone(c.record["urls"]["tripwire"])
        self.assertTrue(c.record["tokens"])

    def test_json_templates_stay_valid_json(self):
        for _ in range(20):
            c = generate("mcp-config", BASE, layers=ALL_LAYERS)
            json.loads(c.files["mcp.json"])

    def test_ids_and_secrets_unique_even_with_same_seed(self):
        a = generate("dotenv", BASE, seed=7)
        b = generate("dotenv", BASE, seed=7)
        self.assertNotEqual(a.record["id"], b.record["id"])
        self.assertFalse(set(a.record["tokens"]) & set(b.record["tokens"]))

    def test_unknown_layer_rejected(self):
        with self.assertRaises(ValueError):
            parse_layers("credential,ransomware")

    def test_manifest_roundtrip_and_token_lookup(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "m.manifest.json"
            m = Manifest(path)
            c = generate("runbook", BASE, layers=ALL_LAYERS)
            m.add(c.record)
            m.save()
            m2 = Manifest(path)
            self.assertEqual(m2.by_id(c.record["id"])["template"], "runbook")
            tok = c.record["tokens"][0]
            self.assertEqual(m2.by_token_in(f"Authorization: Bearer {tok}")["id"], c.record["id"])

    def test_ad_decoy_is_created_disabled(self):
        c = generate("ad-description", BASE, layers=ALL_LAYERS)
        script = next(v for k, v in c.files.items() if k.endswith(".ps1"))
        self.assertIn("-Enabled $false", script)
        desc = script.split("-Description '", 1)[1].rsplit("'", 1)[0]
        self.assertLessEqual(len(desc.replace("''", "'")), 1024)


class UniquenessTests(unittest.TestCase):
    def test_no_phrase_shared_by_most_canaries(self):
        # Guardrail, not a target: no 6-word phrase may appear in more than
        # 30% of canaries. Current measured maximum is roughly 0.17-0.23.
        for template in ("dotenv", "mcp-config", "runbook"):
            report = audit(template, n_canaries=150, n=6, threshold=0.30)
            self.assertEqual(report["ngrams_over_threshold"], 0, report["examples_over_threshold"])


if __name__ == "__main__":
    unittest.main()
