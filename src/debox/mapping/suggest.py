"""Suggestions for a draft: column pairs by name and type, lookup entries by value.

Column names are split into lower-case tokens (``CLIENT_NM`` -> ``client nm``) and each
token is replaced by its canonical form from the synonyms lookup ``mappings/synonyms``
(a mapping of canonical word to a word or list of words, e.g. ``{"customer": ["client",
"cust"], "name": "nm"}``). Pairs score by ``difflib`` similarity and must have
compatible types (``validate.compatible``).
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Iterable, Mapping
from typing import Any

from .validate import compatible, family

THRESHOLD = 0.6
TOP = 3


def synonyms(value: Any) -> dict[str, str]:
    """word -> canonical word, from the ``mappings/synonyms`` lookup value."""
    out: dict[str, str] = {}
    if isinstance(value, Mapping):
        for canonical, words in value.items():
            for word in [words] if isinstance(words, str) else words or []:
                if isinstance(word, str):
                    out[word.lower()] = str(canonical).lower()
    return out


def tokens(name: str, words: Mapping[str, str]) -> str:
    parts = re.findall(r"[a-z]+|\d+", re.sub(r"([a-z])([A-Z])", r"\1 \2", name).lower())
    return " ".join(words.get(p, p) for p in parts)


def columns(
    source: Iterable[Mapping],
    target: Iterable[Mapping],
    *,
    taken_sources: set[str],
    taken_targets: set[str],
    words: Mapping[str, str],
) -> list[dict[str, Any]]:
    """Ranked candidates per unmapped target column (best first, at most ``TOP``)."""
    out = []
    for t in target:
        if t["name"].lower() in taken_targets:
            continue
        scored = []
        for s in source:
            if s["name"].lower() in taken_sources:
                continue
            if not compatible(family(s["type"]), family(t["type"])):
                continue
            score = difflib.SequenceMatcher(
                None, tokens(s["name"], words), tokens(t["name"], words)
            ).ratio()
            if score >= THRESHOLD:
                scored.append({"source": s["name"], "score": round(score, 3)})
        scored.sort(key=lambda c: (-c["score"], c["source"]))
        if scored:
            out.append({"target": t["name"], "candidates": scored[:TOP]})
    return out


def values(source_values: Iterable[Any], reference: Iterable[tuple[Any, Any]]) -> list[dict]:
    """Match source values to ``(match value, target value)`` pairs: exact, then
    case-insensitive, then trimmed and case-insensitive."""
    reference = list(reference)
    tiers = [
        ("exact", lambda v: v),
        ("case", lambda v: v.lower() if isinstance(v, str) else v),
        ("trimmed", lambda v: v.strip().lower() if isinstance(v, str) else v),
    ]
    indexes = []
    for _, norm in tiers:
        index: dict[Any, list[Any]] = {}
        for match, target in reference:
            index.setdefault(norm(match), []).append(target)
        indexes.append(index)
    out = []
    for value in source_values:
        for (how, norm), index in zip(tiers, indexes, strict=True):
            found = index.get(norm(value), [])
            if len(set(map(repr, found))) == 1:
                out.append({"source": [value], "target": found[0], "match": how})
                break
    return out
