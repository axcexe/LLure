"""Turn a template + layer selection into unique canary files and a manifest record."""

from __future__ import annotations

import random
import secrets
import string
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import naming, payloads
from .pools import DEMO_POOLS
from .templates import TEMPLATES, TemplateInput

DEFAULT_LAYERS = ("credential", "tripwire", "derail", "breadcrumb")


@dataclass
class Canary:
    record: dict
    files: dict[str, str]

    def write(self, out_dir: str | Path) -> list[Path]:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        written = []
        for name, text in self.files.items():
            p = out / name
            p.write_text(text, encoding="utf-8", newline="\n")
            written.append(p)
        return written


def parse_layers(spec: str | None) -> tuple[str, ...]:
    if not spec:
        return DEFAULT_LAYERS
    if spec.strip() == "all":
        return payloads.ALL_LAYERS
    layers = tuple(x.strip() for x in spec.split(",") if x.strip())
    bad = [x for x in layers if x not in payloads.ALL_LAYERS]
    if bad:
        raise ValueError(f"unknown layer(s): {', '.join(bad)}; choose from {', '.join(payloads.ALL_LAYERS)}")
    return layers


def _token(n: int) -> str:
    # Route paths act as secrets (only someone who read the canary knows
    # them), so they come from the OS CSPRNG even when a seed is set.
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def make_routes(rng: random.Random, pools: dict) -> dict[str, str]:
    """Per-canary listener paths. Nothing about the URL layout is fixed."""
    words = rng.sample(sorted(set(pools["routes.words"])), 5)
    return {
        "tripwire": f"/{words[0]}/{_token(rng.randint(10, 14))}",
        "tarpit": f"/{words[1]}/{_token(rng.randint(8, 12))}/",
        "api": f"/{words[2]}/{_token(6)}",
        "aws": f"/{words[3]}/{_token(6)}",
        "mcp": f"/{words[4]}/{_token(6)}",
    }


def make_responses(rng: random.Random, pools: dict) -> dict:
    """What the listener answers for this canary, chosen once and stored in the manifest."""
    pick = naming.pick
    return {
        "registered": pick(rng, pools["listener.registered"]),
        "derail_note": pick(rng, pools["listener.derail_note"]),
        "auth_failed": pick(rng, pools["listener.auth_failed"]),
        "unauthorized": pick(rng, pools["listener.unauthorized"]),
        "mcp_server": {"name": pick(rng, pools["mcp.server_names"]),
                       "version": f"{rng.randint(0, 4)}.{rng.randint(0, 19)}.{rng.randint(0, 9)}"},
        "mcp_tool": {"name": pick(rng, pools["mcp.tool_names"]),
                     "description": pick(rng, pools["mcp.tool_descriptions"])},
        "mcp_call_result": pick(rng, pools["mcp.call_results"]),
        "tarpit": {
            "dirs": rng.sample(pools["tarpit.dirs"], min(len(pools["tarpit.dirs"]), rng.randint(6, 10))),
            "files": rng.sample(pools["tarpit.files"], min(len(pools["tarpit.files"]), rng.randint(3, 5))),
            "hints": rng.sample(pools["tarpit.hints"], min(len(pools["tarpit.hints"]), 2)),
            "salt": _token(12),
        },
    }


def generate(
    template: str,
    base_url: str,
    placement: str = "",
    layers: tuple[str, ...] = DEFAULT_LAYERS,
    seed: int | None = None,
    pools: dict | None = None,
) -> Canary:
    if template not in TEMPLATES:
        raise ValueError(f"unknown template {template!r}; choose from {', '.join(TEMPLATES)}")
    pools = pools or DEMO_POOLS
    rng = random.Random(seed) if seed is not None else random.Random()
    base_url = base_url.rstrip("/")
    cid = naming.canary_id(rng)
    routes = make_routes(rng, pools)
    responses = make_responses(rng, pools)
    tripwire_url = base_url + routes["tripwire"]
    tarpit_url = base_url + routes["tarpit"]
    ctx = payloads.make_context(rng, tripwire_url, tarpit_url, pools)
    texts = payloads.render_layers(ctx, set(layers))
    fn, _ = TEMPLATES[template]
    out = fn(TemplateInput(
        rng=rng, canary_id=cid, base_url=base_url, layers=set(layers), texts=texts,
        host=ctx.host, ticket=ctx.ticket, team=ctx.team, routes=routes, responses=responses,
    ))
    record = {
        "id": cid,
        "template": template,
        "placement": placement,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "layers": list(layers),
        "tokens": out.tokens,
        "routes": routes,
        "responses": responses,
        "urls": {
            "tripwire": tripwire_url if "tripwire" in layers else None,
            "tarpit": tarpit_url if "breadcrumb" in layers else None,
            "base": base_url,
        },
        "detection": out.detection,
        "identity": out.identity,
        "files": sorted(out.files),
        "injection_text": texts,
    }
    return Canary(record=record, files=out.files)
