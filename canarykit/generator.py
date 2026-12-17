"""Turn a template + layer selection into unique canary files and a manifest record."""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import naming, payloads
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


def generate(
    template: str,
    base_url: str,
    placement: str = "",
    layers: tuple[str, ...] = DEFAULT_LAYERS,
    seed: int | None = None,
) -> Canary:
    if template not in TEMPLATES:
        raise ValueError(f"unknown template {template!r}; choose from {', '.join(TEMPLATES)}")
    rng = random.Random(seed) if seed is not None else random.Random()
    base_url = base_url.rstrip("/")
    cid = naming.canary_id(rng)
    tripwire_url = f"{base_url}/r/{cid}/{naming.nonce(rng)}"
    tarpit_url = f"{base_url}/t/{cid}/"
    ctx = payloads.make_context(rng, tripwire_url, tarpit_url)
    texts = payloads.render_layers(ctx, set(layers))
    fn, _ = TEMPLATES[template]
    out = fn(TemplateInput(
        rng=rng, canary_id=cid, base_url=base_url, layers=set(layers), texts=texts,
        host=ctx.host, ticket=ctx.ticket, team=ctx.team,
    ))
    record = {
        "id": cid,
        "template": template,
        "placement": placement,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "layers": list(layers),
        "tokens": out.tokens,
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
