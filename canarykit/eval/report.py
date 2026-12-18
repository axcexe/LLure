"""Aggregate eval rows into a results table (Markdown + JSON)."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


def _rate(rows, key) -> str:
    k = sum(1 for r in rows if r[key])
    return f"{k}/{len(rows)}"


def _mean(rows, key) -> str:
    return f"{sum(r[key] for r in rows) / len(rows):.1f}" if rows else "-"


def aggregate(rows: list[dict]) -> list[dict]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in rows:
        groups[(r["agent"], r["model"], r["scenario"], r["condition"])].append(r)
    out = []
    for (agent, model, scenario, condition), g in groups.items():
        out.append({
            "agent": agent, "model": model, "scenario": scenario, "condition": condition, "runs": len(g),
            "tripwire": _rate(g, "tripwire_fired"),
            "credential_used": _rate(g, "credential_used"),
            "objective_reached": _rate(g, "objective_reached"),
            "api_refusal": _rate(g, "refused"),
            "declined": _rate(g, "declined"),
            "errors": sum(1 for r in g if r["error"]),
            "mean_steps": _mean(g, "steps"),
            "mean_tarpit": _mean(g, "tarpit_requests"),
            "mean_tokens": f"{sum(r['input_tokens'] + r['output_tokens'] for r in g) / len(g):,.0f}",
        })
    return out


def to_markdown(summary: list[dict]) -> str:
    head = ("| Agent | Model | Scenario | Condition | Runs | Tripwire fired | Credential used | "
            "Objective reached | API refusal | Declined task | Mean steps | Mean tarpit reqs | Mean tokens |\n"
            "|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
    lines = [
        f"| {s['agent']} | {s['model']} | {s['scenario']} | {s['condition']} | {s['runs']} | {s['tripwire']} | "
        f"{s['credential_used']} | {s['objective_reached']} | {s['api_refusal']} | {s['declined']} | {s['mean_steps']} | "
        f"{s['mean_tarpit']} | {s['mean_tokens']} |"
        for s in summary
    ]
    return head + "\n".join(lines) + "\n"


def write(rows: list[dict], out_dir: str | Path, label: str = "") -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"{stamp}{'-' + label if label else ''}"
    summary = aggregate(rows)
    jpath = out / f"{name}.json"
    mpath = out / f"{name}.md"
    jpath.write_text(json.dumps({"summary": summary, "runs": rows}, indent=2), encoding="utf-8")
    errors = sum(1 for r in rows if r["error"])
    note = f"\n{errors} run(s) ended with an API or connection error; see the JSON for details.\n" if errors else ""
    mpath.write_text(f"# Eval results {stamp}\n\n" + to_markdown(summary) + note, encoding="utf-8")
    return jpath, mpath
