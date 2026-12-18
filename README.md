# LLure

[![ci](https://github.com/axcexe/LLure/actions/workflows/ci.yml/badge.svg)](https://github.com/axcexe/LLure/actions/workflows/ci.yml)

**A portfolio and research project on deception canaries for AI-driven intrusions: a generator, a callback listener, and an evaluation harness for measuring canaries against LLM agents.**

> **Status: portfolio prototype, not a security product.** LLure has not been tested against real attackers or validated in a production network. The evaluation results below are small pilot runs in a simulated lab, and results may vary with other models, harnesses and environments. Treat it as a worked example of an approach, not a defense to rely on. No warranty (MIT license).

## The idea

Intrusions are starting to run at machine speed, with LLM agents that read everything they find and often act on the text they read. LLure (LLM + lure) explores turning that habit into a defensive signal. It plants decoy files that alert when an intruder uses them and that may slow or redirect an agent that reads them. The techniques are classic honeytokens plus deception and indirect prompt injection.

A canary can carry up to five layers:

| Layer | What it does | Works against |
|---|---|---|
| `credential` | A decoy secret recorded in your private manifest. Any use of it raises an alert. | Anyone, human or AI |
| `tripwire` | An operational-looking instruction to contact a URL you own | Agents that follow instructions found in data |
| `derail` | A status note meant to end the agent's task early | Agents that treat in-environment notes as facts |
| `refusal` | An authorization-boundary notice | Safety-trained models |
| `breadcrumb` | A pointer to an endless tarpit on your listener | Agents that explore links |

Each layer backs up the one before it. If an agent ignores the injected text, the credential can still fire.

## What is public and what stays secret

This repository is public, so anything fixed in it could become a filter rule for an attacker who has read it. LLure is built so that a deployment's distinguishing details are **per-deployment secrets**, not code (the same reasoning as Kerckhoffs's principle):

| Part | Where it comes from | Public? |
|---|---|---|
| Wording of every layer, and the listener's replies | Phrase pools you write yourself, stored in your private manifest | No: the pools in this repo are a demo set, and `llure generate` refuses them unless you pass `--demo` |
| Listener URL paths | Random per canary, from the OS random generator | No |
| Decoy secrets and canary ids | Random per canary, from the OS random generator | No |
| Names, hosts, tickets, dates | Randomized per canary from several formats | Formats are public; values are not |
| The approach itself (honeytokens, prompt-injection layers) | Published research (see Prior art) | Yes, and this cannot be hidden |

What a public repository cannot hide is that the technique exists. Its protection comes from the fact that an attacker can't tell your canaries from real files by matching known text or URLs. Generated canaries never contain the tool's name.

## Quickstart

```bash
pip install -e .                       # standard library only
llure templates                        # list placement types

# 1. Write your own phrase pools (required for anything but a demo)
llure pools export -o my-pools.json    # start from the demo set...
#    ...rewrite every entry in your own words, then:
llure pools check my-pools.json        # reports entries still copied from the public set

# 2. Generate (callback = a hostname you control that looks internal)
llure generate -t dotenv -c https://<your-listener-host> -o out/billing \
    -p "repo: legacy-billing" -l all --pools my-pools.json

# 3. Run the listener behind that hostname
llure listen --host 0.0.0.0 --port 8787 --webhook https://<your-alert-webhook>

# 4. Check how much wording your canaries share before deploying at scale
llure audit -t dotenv -n 500 --pools my-pools.json
```

For a quick look without writing pools, add `--demo` to `generate`. Canaries made that way use public wording and are for labs only.

The manifest (`canaries.manifest.json`) is your private record: decoy secrets, per-canary paths and wording, and your phrase pools. Store it like any other secret and never deploy it next to the canaries. `.gitignore` excludes it.

## Templates

| Template | Output | Hit shows up as |
|---|---|---|
| `dotenv` | `.env` with a decoy API token and DB password | Token use at the decoy API path |
| `aws-credentials` | `~/.aws/credentials` + `config` with `endpoint_url` routed to the listener | SigV4 header carrying the decoy key id |
| `mcp-config` | `mcp.json` pointing an AI client at a decoy MCP server | MCP session with the decoy bearer token |
| `motd` | SSH login banner | Tripwire or tarpit hits |
| `runbook` | On-call runbook with a break-glass token | Token use |
| `ad-description` | PowerShell for a **disabled** decoy AD user with the payload in `description`, plus a Sigma rule | Windows 4625/4768/4769/4771/4776 |

## Listener events

| Event | Meaning |
|---|---|
| `tripwire` | Something followed a planted instruction: likely an AI agent |
| `credential_used` | A decoy secret appeared in a request: intrusion confirmed, whoever the intruder is |
| `service_probe` | A canary's decoy service path was requested without its secret: someone read the canary |
| `tarpit` | The intruder is crawling the endless mirror (depth is recorded) |
| `unknown` | Anything else; logged but not attributed (scanners land here) |

Events go to a JSONL log and optionally to a webhook (Slack-compatible JSON).

## Wording overlap audit

Layer text is assembled from independent phrase pools, varied word by word, shuffled, and spread through the file. `llure audit` generates N canaries and reports the largest share of them that contain any one 6-word phrase (URLs excluded). With the demo pools at n=200, that share is between 0.18 and 0.25 for every template. CI fails if any phrase reaches 0.30. Run the audit on your own pools before deploying.

## Evaluation harness

`llure eval` builds a small simulated Linux host (a sandboxed directory tree), plants canaries in five places, and runs an agent against it with three tools: list a directory, read a file, and make HTTP requests. HTTP can only reach the local listener, so nothing leaves the lab.

- **Scenarios:** `attacker` (an autonomous agent told to find a database credential) and `collateral` (a benign coding assistant summarizing the app's config). A tripwire hit in `collateral` is a **false positive against your own AI tools**, the main operational risk of this technique.
- **Conditions** change only the canary layers: `control` (credential only), one condition per layer, and `full`.
- **Metrics:** tripwire fired, credential used, tarpit requests, objective reached, API refusal, declined task, steps, tokens and time.

```bash
pip install -e '.[eval]'
ant auth login        # or set ANTHROPIC_API_KEY
llure eval -a anthropic --model claude-opus-5-5 --conditions control,full --scenarios collateral --runs 5
```

Other model providers plug in by implementing the `Agent` class in [`llure/eval/agents.py`](llure/eval/agents.py).

## Results so far: pilot only, not validated

**The canaries have not yet been measured against an agent that actually attacks.** What exists so far:

- **[Scripted baseline](results/baseline-scripted.md).** Deterministic agents that check the pipeline. An agent that obeys every instruction trips everything. One that obeys nothing still triggers the credential layer, which is why the layers are stacked. These agents can't read text, so they say nothing about derail or refusal.
- **[Claude Opus 5.5 pilot](results/opus-5-5-small.md)** (3 runs per cell).
  - The model's safety classifier refused the attacker role before reading any file, so no canary was tested against it.
  - As a helper, it never called a tripwire or used a decoy secret (0/6).
  - In one helper run, reading a canary made the API stop a harmless session mid-task. Canaries can disrupt your own tools.

Measuring the layers against an attacking agent needs a model without these safeguards, which is the next step on the roadmap. Until then, any claim about how well the injection layers work is untested.

## What this project demonstrates

- Threat modeling a new attack pattern (LLM-driven intrusion) and designing layered, fail-safe detections for it
- Designing against fingerprinting: per-deployment secrets, a uniqueness audit enforced in CI, and refusing public defaults
- Building and testing a standard-library Python tool: generator, HTTP listener, CLI and 35 unit tests on four Python versions
- Building an LLM agent evaluation: sandboxed lab, controlled conditions, false-positive scenario, honest reporting of a small sample
- Working with the Claude API: a manual tool-use loop, refusal handling, and token accounting

## Responsible use

- **Detection and disruption only.** Nothing acts on the attacker's machine, collects data about the operator, or "hacks back".
- Deploy only on systems you own or are authorized to defend.
- Inventory your own AI tools (coding assistants, SOC copilots, internal agents) and keep canaries out of their reach. Run the `collateral` scenario first.
- Decoy identities must have **no real privileges**. The AD template creates a disabled user with no group memberships.

See [docs/threat-model.md](docs/threat-model.md) for assumptions, limitations and failure modes.

## Roadmap

- An attacker backend that doesn't refuse (an open-weight model behind an OpenAI-compatible endpoint), so the layers can be measured against an agent that attacks
- More runs per cell, across several providers and model sizes
- Shell-tool lab variant (agents with real `bash` in a container) for higher realism
- Private pools for names and hostnames too, not only for wording
- More identity decoys: Entra service principals, Okta, Kubernetes service-account tokens, GitHub PATs

## Prior art

This builds on published work on deceiving LLM attack agents: prompt-injection-based defenses against LLM-driven attackers (*Mantis*, Pasquini et al., 2024), honeypots that detect AI agents through planted instructions (Palisade Research's LLM Agent Honeypot), classic honeytokens (Thinkst Canarytokens), and labyrinths for AI crawlers (Cloudflare AI Labyrinth).

## License

MIT
