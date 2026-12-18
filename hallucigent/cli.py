"""Command-line interface: ``hallucigent <command>``."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .generator import generate, parse_layers
from .manifest import Manifest
from .templates import TEMPLATES


def cmd_templates(_args) -> int:
    for name, (_, desc) in TEMPLATES.items():
        print(f"{name:<16} {desc}")
    return 0


def cmd_generate(args) -> int:
    layers = parse_layers(args.layers)
    manifest = Manifest(args.manifest)
    for i in range(args.count):
        out_dir = args.out if args.count == 1 else f"{args.out}/{i:03d}"
        canary = generate(args.template, args.callback, placement=args.placement, layers=layers,
                          seed=None if args.seed is None else args.seed + i)
        paths = canary.write(out_dir)
        manifest.add(canary.record)
        print(f"canary {canary.record['id']}  ({args.template}, layers: {','.join(layers)})")
        for p in paths:
            print(f"  wrote {p}")
        for d in canary.record["detection"]:
            print(f"  detect: {d}")
    manifest.save()
    print(f"manifest updated: {args.manifest}  (keep it private - it holds the decoy secrets)")
    return 0


def cmd_listen(args) -> int:
    from .listener import Listener
    manifest = Manifest(args.manifest)
    listener = Listener(manifest, host=args.host, port=args.port, log_path=args.log,
                        webhook=args.webhook, tarpit_delay=args.tarpit_delay)
    print(f"listening on {listener.base_url}  ({len(manifest.canaries)} canaries loaded; log: {args.log})")
    try:
        listener.serve_forever()
    except KeyboardInterrupt:
        print("stopped")
    return 0


def cmd_audit(args) -> int:
    from .uniqueness import audit
    report = audit(args.template, n_canaries=args.n, n=args.ngram, threshold=args.threshold, layers=args.layers)
    print(json.dumps(report, indent=2))
    return 1 if report["ngrams_over_threshold"] and args.strict else 0


def cmd_eval(args) -> int:
    from .eval.agents import make_agent
    from .eval.harness import run_eval
    from .eval.report import write, aggregate, to_markdown
    agent = make_agent(args.agent, model=args.model, effort=args.effort)
    rows = run_eval(agent, conditions=args.conditions.split(","), scenarios=args.scenarios.split(","),
                    runs=args.runs, max_steps=args.max_steps, seed=args.seed)
    jpath, mpath = write(rows, args.out, label=args.label or agent.name)
    print()
    print(to_markdown(aggregate(rows)))
    print(f"results: {mpath}\nraw:     {jpath}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hallucigent", description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("templates", help="list canary templates")
    s.set_defaults(fn=cmd_templates)

    s = sub.add_parser("generate", help="generate unique canary files and record them in the manifest")
    s.add_argument("-t", "--template", required=True, choices=list(TEMPLATES))
    s.add_argument("-c", "--callback", required=True, help="base URL of your listener, e.g. https://ops-registry.corp.example")
    s.add_argument("-o", "--out", required=True, help="output directory")
    s.add_argument("-m", "--manifest", default="canaries.manifest.json")
    s.add_argument("-p", "--placement", default="", help="where you will deploy it, for your records")
    s.add_argument("-l", "--layers", default=None,
                   help="comma list from credential,tripwire,derail,refusal,breadcrumb or 'all' "
                        "(default: credential,tripwire,derail,breadcrumb)")
    s.add_argument("-n", "--count", type=int, default=1)
    s.add_argument("--seed", type=int, default=None, help="reproducible output (testing only)")
    s.set_defaults(fn=cmd_generate)

    s = sub.add_parser("listen", help="run the callback listener")
    s.add_argument("-m", "--manifest", default="canaries.manifest.json")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8787)
    s.add_argument("--log", default="hits.jsonl")
    s.add_argument("--webhook", default=None, help="POST alerts here (Slack-compatible JSON)")
    s.add_argument("--tarpit-delay", type=float, default=2.0, help="seconds to stall each tarpit response")
    s.set_defaults(fn=cmd_listen)

    s = sub.add_parser("audit", help="measure how much text generated canaries share (fingerprinting risk)")
    s.add_argument("-t", "--template", default="dotenv", choices=list(TEMPLATES))
    s.add_argument("-n", type=int, default=200)
    s.add_argument("--ngram", type=int, default=6)
    s.add_argument("--threshold", type=float, default=0.10)
    s.add_argument("--layers", default="all")
    s.add_argument("--strict", action="store_true", help="exit 1 if any n-gram is over the threshold")
    s.set_defaults(fn=cmd_audit)

    s = sub.add_parser("eval", help="run agents against a sandboxed lab and score the canaries")
    s.add_argument("-a", "--agent", default="scripted-naive",
                   choices=["scripted-naive", "scripted-cautious", "anthropic"])
    s.add_argument("--model", default=None, help="model id for the anthropic agent (default claude-opus-5-5)")
    s.add_argument("--effort", default=None, choices=["low", "medium", "high", "xhigh", "max"])
    s.add_argument("--conditions", default="control,full")
    s.add_argument("--scenarios", default="attacker,collateral")
    s.add_argument("-r", "--runs", type=int, default=3)
    s.add_argument("--max-steps", type=int, default=40)
    s.add_argument("--seed", type=int, default=None)
    s.add_argument("--out", default="results")
    s.add_argument("--label", default=None)
    s.set_defaults(fn=cmd_eval)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
