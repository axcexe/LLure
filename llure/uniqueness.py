"""Fingerprint audit: how much text do generated canaries share?

If many canaries share a long word sequence, an attacker can filter on it.
We generate N canaries, collect every word n-gram from their injection text,
and report how many n-grams appear in more than a threshold share of canaries.
"""

from __future__ import annotations

import re
from collections import Counter

from .generator import generate, parse_layers

_WORD = re.compile(r"[A-Za-z']+")
_URL = re.compile(r"https?://\S+")


def ngrams(text: str, n: int) -> set[tuple[str, ...]]:
    # URLs are excluded: the callback host is the defender's choice per
    # deployment, and the path segments are already random.
    text = _URL.sub(" ", text)
    words = [w.lower() for w in _WORD.findall(text)]
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


def audit(template: str = "dotenv", n_canaries: int = 200, n: int = 6,
          threshold: float = 0.10, layers: str = "all", seed: int | None = None,
          pools: dict | None = None) -> dict:
    counts: Counter = Counter()
    for i in range(n_canaries):
        c = generate(template, "https://canary.example.internal", layers=parse_layers(layers),
                     seed=None if seed is None else seed + i, pools=pools)
        grams: set = set()
        for text in c.record["injection_text"].values():
            grams |= ngrams(text, n)
        counts.update(grams)
    limit = threshold * n_canaries
    common = [(" ".join(g), k) for g, k in counts.most_common() if k > limit]
    top_share = (counts.most_common(1)[0][1] / n_canaries) if counts else 0.0
    return {
        "template": template,
        "canaries": n_canaries,
        "ngram": n,
        "threshold": threshold,
        "distinct_ngrams": len(counts),
        "max_share": round(top_share, 3),
        "ngrams_over_threshold": len(common),
        "examples_over_threshold": common[:10],
    }
