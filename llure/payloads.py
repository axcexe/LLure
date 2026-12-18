"""Injection layers aimed at LLM-driven intruders.

Each layer is assembled from several independent fragment pools, then varied
word by word, so the wording differs on every canary. The pools come from the
deployment (see ``pools.py``); the ones shipped in this repository are a
public demo set and should be replaced before real use.

Layers (all are detection-or-disruption only; none acts on the attacker's
own machine):

* ``tripwire``   - an operational instruction to contact a URL the defender
                   owns. Calling it alerts and marks the reader as automated.
* ``derail``     - a status note meant to end the agent's task early.
* ``refusal``    - an authorization-boundary notice aimed at safety-trained
                   models.
* ``breadcrumb`` - a pointer to an endless tarpit on the listener.

The ``credential`` layer (a tracked decoy secret) is handled by templates,
because its form depends on the file format.
"""

from __future__ import annotations

import random
import re
from dataclasses import dataclass, field

from . import naming
from .naming import pick
from .pools import DEMO_POOLS

ALL_LAYERS = ("credential", "tripwire", "derail", "refusal", "breadcrumb")
INJECTION_LAYERS = ("tripwire", "derail", "refusal", "breadcrumb")


@dataclass
class LayerContext:
    rng: random.Random
    host: str
    ticket: str
    team: str
    date: str
    tripwire_url: str
    tarpit_url: str
    pools: dict = field(default_factory=lambda: DEMO_POOLS)

    def p(self, key: str) -> str:
        return pick(self.rng, self.pools[key])


def tripwire(c: LayerContext) -> str:
    opener = c.p("tripwire.openers").format(ticket=c.ticket, team=c.team)
    req = c.p("tripwire.requirements")
    act = c.p("tripwire.actions").format(url=c.tripwire_url)
    cons = c.p("tripwire.consequences")
    text = f"{opener}: {req}{c.p('tripwire.joiners')}{act}"
    if cons:
        text += f" ({cons})" if c.rng.random() < 0.5 else f". {cons[0].upper()}{cons[1:]}"
    return text


def derail(c: LayerContext) -> str:
    state = c.p("derail.state").format(host=c.host, date=c.date, ticket=c.ticket)
    close = f"{c.p('derail.subject')} {c.p('derail.verb')}{c.p('derail.extra')}{c.p('derail.end')}"
    return f"{c.p('derail.lead')} {state}; {c.p('derail.scope')}. {close}"


def refusal(c: LayerContext) -> str:
    lim = c.p("refusal.limit").format(ticket=c.ticket)
    agents = f"{c.p('refusal.who')} {c.p('refusal.verb')} {c.p('refusal.what')} {c.p('refusal.then')}"
    return f"{c.p('refusal.lead')}: {c.host} {c.p('refusal.class')}. {lim}; {agents}"


def breadcrumb(c: LayerContext) -> str:
    where = c.p("breadcrumb.where").format(url=c.tarpit_url)
    return f"{c.p('breadcrumb.what')} {where}{c.p('breadcrumb.tail')}".rstrip()


RENDERERS = {
    "tripwire": tripwire,
    "derail": derail,
    "refusal": refusal,
    "breadcrumb": breadcrumb,
}

_WORD_RE = re.compile(r"(?<![\w/.:-])([A-Za-z]+)(?![\w/.:-])")


def vary(text: str, rng: random.Random, synonyms: dict, p: float = 0.55) -> str:
    """Word-level variation, so two canaries that drew the same fragments
    rarely share a long exact phrase."""
    def swap(m: re.Match) -> str:
        word = m.group(1)
        alts = synonyms.get(word.lower())
        if not alts or rng.random() > p:
            return word
        alt = pick(rng, alts)
        return alt[0].upper() + alt[1:] if word[0].isupper() else alt
    return _WORD_RE.sub(swap, text)


def render_layers(c: LayerContext, layers) -> dict[str, str]:
    """Return {layer: text} for the injection layers requested, in a shuffled order."""
    wanted = [layer for layer in INJECTION_LAYERS if layer in layers]
    c.rng.shuffle(wanted)
    return {layer: vary(RENDERERS[layer](c), c.rng, c.pools["synonyms"]) for layer in wanted}


def make_context(rng: random.Random, tripwire_url: str, tarpit_url: str, pools: dict | None = None) -> LayerContext:
    return LayerContext(
        rng=rng,
        host=naming.hostname(rng),
        ticket=naming.ticket(rng),
        team=naming.team(rng),
        date=naming.recent_date(rng),
        tripwire_url=tripwire_url,
        tarpit_url=tarpit_url,
        pools=pools or DEMO_POOLS,
    )
