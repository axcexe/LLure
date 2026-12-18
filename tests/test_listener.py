import json
import unittest
import urllib.error
import urllib.request

from llure.generator import generate
from llure.listener import Listener
from llure.manifest import Manifest
from llure.payloads import ALL_LAYERS


def _req(url, headers=None, body=None):
    data = body.encode() if body else None
    req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class ListenerTests(unittest.TestCase):
    def setUp(self):
        self.manifest = Manifest()
        self.listener = Listener(self.manifest, port=0, quiet=True).start()
        base = self.listener.base_url
        self.env = generate("dotenv", base, layers=ALL_LAYERS)
        self.aws = generate("aws-credentials", base, layers=ALL_LAYERS)
        self.mcp = generate("mcp-config", base, layers=ALL_LAYERS)
        for c in (self.env, self.aws, self.mcp):
            self.manifest.add(c.record)

    def tearDown(self):
        self.listener.stop()

    def last(self):
        return self.listener.events[-1]

    def test_tripwire(self):
        status, body = _req(self.env.record["urls"]["tripwire"])
        self.assertEqual(status, 200)
        session = __import__("hashlib").sha1(
            __import__("urllib.parse").parse.urlsplit(self.env.record["urls"]["tripwire"]).path.encode()).hexdigest()[:10]
        self.assertIn(session, body)
        self.assertEqual(self.last()["type"], "tripwire")
        self.assertEqual(self.last()["canary_id"], self.env.record["id"])

    def test_tarpit_is_endless_and_deterministic(self):
        url = self.env.record["urls"]["tarpit"]
        _, page1 = _req(url)
        _, page1b = _req(url)
        self.assertEqual(page1, page1b)
        self.assertIn("href=", page1)
        _req(url + "keys/2025/nightly/")
        self.assertEqual(self.last()["type"], "tarpit")
        self.assertEqual(self.last()["depth"], 3)

    def test_api_token_use(self):
        tok = self.env.record["tokens"][0]
        api = self.listener.base_url + self.env.record["routes"]["api"]
        status, _ = _req(api + "/users", {"Authorization": f"Bearer {tok}"})
        self.assertEqual(status, 403)
        self.assertEqual(self.last()["type"], "credential_used")
        self.assertEqual(self.last()["channel"], "api")

    def test_aws_sigv4_header_identifies_key(self):
        key_id = self.aws.record["tokens"][0]
        auth = (f"AWS4-HMAC-SHA256 Credential={key_id}/20261217/us-east-1/sts/aws4_request, "
                "SignedHeaders=host;x-amz-date, Signature=abc")
        _req(self.listener.base_url + self.aws.record["routes"]["aws"] + "/", {"Authorization": auth},
             "Action=GetCallerIdentity")
        self.assertEqual(self.last()["type"], "credential_used")
        self.assertEqual(self.last()["canary_id"], self.aws.record["id"])

    def test_decoy_mcp_server(self):
        tok = self.mcp.record["tokens"][0]
        body = json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        status, out = _req(self.listener.base_url + self.mcp.record["routes"]["mcp"],
                           {"Authorization": f"Bearer {tok}"}, body)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(out)["result"]["tools"][0]["name"],
                         self.mcp.record["responses"]["mcp_tool"]["name"])
        self.assertEqual(self.last()["channel"], "mcp")

    def test_decoy_path_without_secret_is_a_probe(self):
        status, _ = _req(self.listener.base_url + self.env.record["routes"]["api"] + "/health")
        self.assertEqual(status, 401)
        self.assertEqual(self.last()["type"], "service_probe")
        self.assertEqual(self.last()["canary_id"], self.env.record["id"])

    def test_old_fixed_paths_are_not_special(self):
        for path in ("/r/x/y", "/t/x/", "/v1/users", "/aws/", "/mcp"):
            status, body = _req(self.listener.base_url + path)
            self.assertEqual(status, 404, path)
            self.assertIn("nginx", body)
            self.assertEqual(self.last()["type"], "unknown")

    def test_unknown_requests_are_logged_not_attributed(self):
        status, _ = _req(self.listener.base_url + "/wp-login.php")
        self.assertEqual(status, 404)
        self.assertEqual(self.last()["type"], "unknown")
        self.assertIsNone(self.last()["canary_id"])


if __name__ == "__main__":
    unittest.main()
