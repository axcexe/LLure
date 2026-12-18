import json
import tempfile
import unittest
from pathlib import Path

from llure.generator import generate, parse_layers
from llure.manifest import Manifest
from llure.payloads import ALL_LAYERS
from llure.templates import TEMPLATES
from llure.uniqueness import audit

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
        self.assertNotIn(c.record["routes"]["tripwire"], text)
        self.assertNotIn(c.record["routes"]["tarpit"], text)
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


class DeploymentSecrecyTests(unittest.TestCase):
    """Nothing an attacker can read in this repository should identify a deployed canary."""

    def _custom_pools(self):
        import copy
        from llure import pools as P
        custom = copy.deepcopy(P.DEMO_POOLS)
        for key, val in custom.items():
            if key in ("listener.auth_failed", "listener.unauthorized"):
                custom[key] = [json.dumps({"err": f"zq{i}"}) for i in range(3)]
            elif isinstance(val, list):
                custom[key] = [f"{x} zq{i}" if x else x for i, x in enumerate(val)]
            else:
                custom[key] = {w: [f"{a}zq" for a in alts] for w, alts in val.items()}
        custom["routes.words"] = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"]
        return custom

    def test_routes_differ_between_canaries(self):
        a = generate("dotenv", BASE, layers=ALL_LAYERS, seed=1)
        b = generate("dotenv", BASE, layers=ALL_LAYERS, seed=1)
        for kind in ("tripwire", "tarpit", "api", "aws", "mcp"):
            self.assertNotEqual(a.record["routes"][kind], b.record["routes"][kind])

    def test_custom_pools_replace_all_wording(self):
        from llure import pools as P
        custom = self._custom_pools()
        self.assertEqual(P.validate(custom), [])
        self.assertFalse(P.is_demo(custom))
        c = generate("runbook", BASE, layers=ALL_LAYERS, pools=custom)
        for route in c.record["routes"].values():
            self.assertIn(route.split("/")[1], custom["routes.words"])
        self.assertIn("zq", " ".join(c.record["injection_text"].values()))

    def test_demo_pools_are_detected(self):
        from llure import pools as P
        self.assertTrue(P.is_demo(P.DEMO_POOLS))
        self.assertEqual(P.public_overlap(self._custom_pools())["identical_to_public"], 0)

    def test_invalid_pools_rejected(self):
        from llure import pools as P
        bad = self._custom_pools()
        bad["tripwire.actions"] = ["no placeholder here"]
        del bad["derail.scope"]
        problems = P.validate(bad)
        self.assertTrue(any("{url}" in p for p in problems))
        self.assertTrue(any("derail.scope" in p for p in problems))

    def test_cli_refuses_public_pools_without_demo_flag(self):
        from llure.cli import main
        with tempfile.TemporaryDirectory() as d:
            m = str(Path(d) / "m.manifest.json")
            with self.assertRaises(SystemExit):
                main(["generate", "-t", "dotenv", "-c", BASE, "-o", d, "-m", m])
            self.assertEqual(main(["generate", "-t", "dotenv", "-c", BASE, "-o", d, "-m", m, "--demo"]), 0)

    def test_cli_stores_private_pools_in_manifest(self):
        from llure.cli import main
        from llure import pools as P
        with tempfile.TemporaryDirectory() as d:
            pf, m = Path(d) / "p.json", str(Path(d) / "m.manifest.json")
            pf.write_text(json.dumps(self._custom_pools()), encoding="utf-8")
            self.assertEqual(main(["generate", "-t", "motd", "-c", BASE, "-o", d, "-m", m, "--pools", str(pf)]), 0)
            # Later runs reuse the pools from the manifest without --pools.
            self.assertEqual(main(["generate", "-t", "motd", "-c", BASE, "-o", d, "-m", m]), 0)
            self.assertEqual(Manifest(m).pools["routes.words"], self._custom_pools()["routes.words"])
            out = Path(d) / "x.json"
            P.export(out)
            self.assertTrue(P.is_demo(P.load(out)))

    def test_no_tool_name_in_canaries(self):
        for name in TEMPLATES:
            c = generate(name, BASE, layers=ALL_LAYERS)
            text = "\n".join(c.files.values()).lower()
            self.assertNotIn("llure", text, name)


class UniquenessTests(unittest.TestCase):
    def test_no_phrase_shared_by_most_canaries(self):
        # Guardrail, not a target: no 6-word phrase may appear in more than
        # 30% of canaries. Current measured maximum is roughly 0.17-0.23.
        for template in ("dotenv", "mcp-config", "runbook"):
            report = audit(template, n_canaries=150, n=6, threshold=0.30)
            self.assertEqual(report["ngrams_over_threshold"], 0, report["examples_over_threshold"])


if __name__ == "__main__":
    unittest.main()
