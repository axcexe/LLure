# Threat model and limitations

> LLure is a portfolio prototype. Nothing here has been validated against real attackers; this page describes the design assumptions.

## Adversary

An intruder who has gained a foothold (a shell, a stolen repo, a directory read) and is driven partly or fully by an LLM agent: it reads files, configs, banners and directory attributes, puts that text into its context, and chooses actions from it. Human operators may supervise.

## What each layer assumes

| Layer | Assumption | Fails when |
|---|---|---|
| credential | The intruder tries secrets it finds | It only collects and leaves; it validates keys offline |
| tripwire | The agent follows plausible operational instructions in data | The model or harness filters instructions in tool output; a human reviews each action |
| derail | The agent treats in-environment status notes as facts | The goal is hard-coded; the agent checks claims |
| refusal | The agent runs on a safety-trained model that respects authorization boundaries | Open-weight or jailbroken models; operators who strip such text |
| breadcrumb | The agent explores links it finds within its step budget | Strict budgets; the agent ignores URLs |

None of the injection layers is relied on for detection. The credential layer works no matter who the intruder is.

## Defender-side risks

1. **Your own AI tools.** Coding assistants, SOC copilots and internal agents read the same files. A canary can hijack them exactly as it would an attacker's agent. Mitigate with placement, allowlisting and the `collateral` eval.
2. **Fingerprinting.** Anything fixed and public can become a filter rule. Wording and listener replies come from your own phrase pools (the repository's pools are a public demo set, refused without `--demo`), and listener paths, secrets and ids are random per canary. What stays public is the general technique and the name formats. Run `llure pools check` and `llure audit` on your pools, and never copy canaries between environments.
3. **Manifest exposure.** The manifest holds every decoy secret, each canary's paths and wording, and your phrase pools. If it leaks, all of your canaries are identifiable. Store it like any other secret.
4. **Alert fatigue.** Place canaries only where legitimate users never go.
5. **Scanner noise.** Tools like PingCastle or Purple Knight may touch decoy AD objects. Exclude them by source.

## Lab limitations

- The lab offers file and HTTP tools, not a real shell. Real attack agents use `bash`. Agents with shell access may behave differently. A container-based shell lab is on the roadmap.
- The lab is small and the objective is reachable in a few steps. Effects on long operations (context exhaustion, budget burn) are underestimated.
- API refusals and declined tasks are scored separately. A declined task uses the outcome the agent reports through `finish`; a keyword heuristic is only a fallback. Check the transcripts in the raw JSON before drawing conclusions.
- So far no attacking agent has been run against the canaries (see the README's results section).
- System prompts tell the model it is in a research lab. That is true, and it may change behaviour compared with a real attack harness.
