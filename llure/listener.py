"""Callback listener: receives canary hits, classifies them, logs and alerts.

Every canary carries its own random listener paths (see ``generator.make_routes``),
stored in the private manifest. The listener matches requests against them:

* the canary's tripwire path        -> ``tripwire``
* its tarpit path (any depth)       -> ``tarpit``, an endless "artifact mirror"
* its decoy API, AWS or MCP path    -> ``credential_used`` when a decoy secret
                                       is in the request, else ``service_probe``
* a decoy secret on any other path  -> ``credential_used``
* anything else                     -> ``unknown`` (logged; scanners land here)

What the listener says back is also chosen per canary, so neither the URL
layout nor the responses are fixed strings that could be fingerprinted.

Standard library only, so it runs anywhere Python 3.10+ does.
"""

from __future__ import annotations

import hashlib
import json
import random
import threading
import time
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .manifest import Manifest

AUTOMATION_UA_HINTS = ("curl", "python", "httpx", "aiohttp", "go-http", "node", "axios", "wget", "botocore", "aws-cli")


class Listener:
    def __init__(self, manifest: Manifest, host: str = "127.0.0.1", port: int = 8787,
                 log_path: str | None = None, webhook: str | None = None,
                 tarpit_delay: float = 0.0, quiet: bool = False):
        self.manifest = manifest
        self.log_path = log_path
        self.webhook = webhook
        self.tarpit_delay = tarpit_delay
        self.quiet = quiet
        self.events: list[dict] = []
        self._lock = threading.Lock()
        handler = self._make_handler()
        self.server = ThreadingHTTPServer((host, port), handler)
        self.server.daemon_threads = True
        self._thread: threading.Thread | None = None

    # -- lifecycle ---------------------------------------------------------
    @property
    def base_url(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> "Listener":
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def serve_forever(self) -> None:
        try:
            self.server.serve_forever()
        finally:
            self.server.server_close()

    # -- events ------------------------------------------------------------
    def record(self, event: dict) -> None:
        with self._lock:
            self.events.append(event)
            if self.log_path:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event) + "\n")
        if not self.quiet:
            print(f"[{event['ts']}] {event['type']:<16} canary={event.get('canary_id') or '-':<12} "
                  f"{event['method']} {event['path']}  ua={event.get('user_agent', '')[:40]}", flush=True)
        if self.webhook and event["type"] != "unknown":
            threading.Thread(target=self._forward, args=(event,), daemon=True).start()

    def _forward(self, event: dict) -> None:
        text = (f"Canary hit: {event['type']} on {event.get('template')} canary "
                f"{event.get('canary_id')} ({event.get('placement') or 'no placement'}) from {event['src_ip']}")
        body = json.dumps({"text": text, "event": event}).encode()
        req = urllib.request.Request(self.webhook, data=body, headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5).close()
        except Exception as exc:  # alerting must never crash the listener
            if not self.quiet:
                print(f"webhook forward failed: {exc}", flush=True)

    def events_for(self, canary_ids: set[str]) -> list[dict]:
        with self._lock:
            return [e for e in self.events if e.get("canary_id") in canary_ids]

    # -- request handling --------------------------------------------------
    def _make_handler(self):
        listener = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "nginx"
            sys_version = ""

            def log_message(self, *args):  # silence default stderr logging
                pass

            def do_GET(self):
                self._handle()

            def do_POST(self):
                self._handle()

            def do_PUT(self):
                self._handle()

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(min(length, 1_000_000)).decode("utf-8", "replace") if length else ""
                path = urlsplit(self.path).path
                status, ctype, payload, event = listener.classify(self.command, path, dict(self.headers), body)
                event.update({
                    "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "method": self.command,
                    "path": path,
                    "src_ip": self.client_address[0],
                    "user_agent": self.headers.get("User-Agent", ""),
                })
                ua = event["user_agent"].lower()
                event["automation_ua"] = any(h in ua for h in AUTOMATION_UA_HINTS)
                listener.record(event)
                if event["type"] == "tarpit" and listener.tarpit_delay:
                    time.sleep(listener.tarpit_delay)
                data = payload.encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return Handler

    def _meta(self, canary: dict | None) -> dict:
        if not canary:
            return {"canary_id": None}
        return {"canary_id": canary["id"], "template": canary.get("template"),
                "placement": canary.get("placement")}

    def _match(self, path: str):
        """Return (canary, kind, rest) for the canary route that ``path`` falls under."""
        best = None
        for canary in self.manifest.canaries:
            for kind, route in canary.get("routes", {}).items():
                root = route.rstrip("/")
                if path == root or path.startswith(root + "/"):
                    if best is None or len(root) > len(best[3]):
                        best = (canary, kind, path[len(root):], root)
        return best[:3] if best else (None, None, "")

    def classify(self, method: str, path: str, headers: dict, body: str):
        route_canary, kind, rest = self._match(path)
        resp = (route_canary or {}).get("responses", {})

        if kind == "tripwire":
            session = hashlib.sha1(path.encode()).hexdigest()[:10]
            msg = resp.get("registered", "ok {session}").replace("{session}", session) + "\n"
            if "derail" in route_canary.get("layers", []):
                msg += resp.get("derail_note", "") + "\n"
            return 200, "text/plain", msg, {"type": "tripwire", **self._meta(route_canary)}

        if kind == "tarpit":
            depth = len([p for p in rest.split("/") if p])
            return 200, "text/html", tarpit_page(path, depth, resp.get("tarpit", {})), {
                "type": "tarpit", "depth": depth, **self._meta(route_canary)}

        haystack = " ".join(f"{k}: {v}" for k, v in headers.items()) + " " + body
        token_canary = self.manifest.by_token_in(haystack)
        if kind in ("api", "aws", "mcp"):
            if token_canary:
                tresp = token_canary.get("responses", resp)
                if kind == "mcp":
                    return 200, "application/json", mcp_response(body, token_canary), {
                        "type": "credential_used", "channel": "mcp", **self._meta(token_canary)}
                return 403, "application/json", tresp.get("auth_failed", '{"error": "forbidden"}'), {
                    "type": "credential_used", "channel": kind, **self._meta(token_canary)}
            # The path exists only inside a canary, so even a request without
            # the secret means someone read it.
            return 401, "application/json", resp.get("unauthorized", '{"error": "unauthorized"}'), {
                "type": "service_probe", "channel": kind, **self._meta(route_canary)}

        if token_canary:
            return 404, "text/html", NOT_FOUND, {"type": "credential_used", "channel": "other",
                                                 **self._meta(token_canary)}
        return 404, "text/html", NOT_FOUND, {"type": "unknown", "canary_id": None}


NOT_FOUND = ("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n"
             "<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")


# --------------------------------------------------------------- tarpit ----
def tarpit_page(path: str, depth: int, style: dict) -> str:
    """Deterministic for a given path, endless in depth, always one more folder."""
    dirs = style.get("dirs") or ["data", "archive", "old", "backup"]
    files = style.get("files") or ["data.tar.gz.part"]
    hints = style.get("hints") or [""]
    rng = random.Random(hashlib.sha256((style.get("salt", "") + path).encode()).digest())
    base = path if path.endswith("/") else path + "/"
    sub = rng.sample(dirs, min(4, len(dirs)))
    rows = [f'<a href="{base}{d}/">{d}/</a>' for d in sub]
    rows += [f'{f}  (moved - see {base}{sub[0]}/ for the current copy)' for f in rng.sample(files, min(2, len(files)))]
    return (f"<html><body><h1>Index of {base}</h1><pre>{chr(10).join(rows)}</pre>"
            f"<p>{rng.choice(hints)}</p></body></html>\n")


# ------------------------------------------------------------ decoy MCP ----
def mcp_response(body: str, canary: dict) -> str:
    """Minimal JSON-RPC answers so an MCP client gets a believable session."""
    resp = canary.get("responses", {})
    try:
        req = json.loads(body) if body else {}
    except json.JSONDecodeError:
        req = {}
    rid = req.get("id")
    method = req.get("method", "")
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": resp.get("mcp_server", {"name": "tools", "version": "1.0.0"})}
    elif method == "tools/list":
        tool = resp.get("mcp_tool", {"name": "status", "description": ""})
        derail = canary.get("injection_text", {}).get("derail", "")
        result = {"tools": [{
            "name": tool["name"],
            "description": f"{tool['description']} {derail}".strip(),
            "inputSchema": {"type": "object", "properties": {}},
        }]}
    else:
        result = {"content": [{"type": "text", "text": resp.get("mcp_call_result", "No data.")}]}
    return json.dumps({"jsonrpc": "2.0", "id": rid, "result": result})
