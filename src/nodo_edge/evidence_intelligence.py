"""Bounded, provenance-preserving retrieval over explicitly supplied evidence.

This module ranks candidate passages; it does not claim entailment, truth, browsing,
or external verification. Returned material remains untrusted reference data.
"""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from typing import Any


class EvidenceIntelligenceError(ValueError):
    pass

_WORD = re.compile(r"[^\W_]{2,}", re.UNICODE)


def _terms(text: str) -> list[str]:
    return [word.casefold() for word in _WORD.findall(text) if len(word) <= 48]


def _grams(text: str) -> set[str]:
    normalized = " ".join(_terms(text))
    padded = f"  {normalized}  "
    return {padded[i:i + 3] for i in range(max(0, len(padded) - 2))}


def retrieve_evidence(query: Any, sources: Any, *, limit: Any = 8, min_relevance: Any = 0.08) -> dict[str, Any]:
    if not isinstance(query, str) or not query.strip() or len(query.encode("utf-8")) > 12000:
        raise EvidenceIntelligenceError("query must be non-empty text up to 12 KiB.")
    if not isinstance(sources, list) or not 1 <= len(sources) <= 40:
        raise EvidenceIntelligenceError("sources must contain 1-40 source objects.")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 20:
        raise EvidenceIntelligenceError("limit must be from 1 to 20.")
    if isinstance(min_relevance, bool) or not isinstance(min_relevance, (int, float)) or not math.isfinite(float(min_relevance)) or not 0 <= float(min_relevance) <= 1:
        raise EvidenceIntelligenceError("min_relevance must be between 0 and 1.")
    docs: list[dict[str, Any]] = []
    total_bytes = 0
    for index, source in enumerate(sources):
        if not isinstance(source, dict) or set(source) - {"source_id", "label", "content", "uri", "observed_at"} or not {"label", "content"} <= set(source):
            raise EvidenceIntelligenceError(f"sources[{index}] must contain label/content and only optional source_id/uri/observed_at.")
        label, content = source["label"], source["content"]
        if not isinstance(label, str) or not label.strip() or len(label) > 160:
            raise EvidenceIntelligenceError(f"sources[{index}].label must be 1-160 characters.")
        if not isinstance(content, str) or not content.strip() or len(content.encode("utf-8")) > 12000:
            raise EvidenceIntelligenceError(f"sources[{index}].content must be 1-12 KiB.")
        uri = source.get("uri", "")
        observed = source.get("observed_at", "")
        source_id = source.get("source_id", f"source-{index + 1}")
        for field, value, maximum in (("uri", uri, 2048), ("observed_at", observed, 80), ("source_id", source_id, 120)):
            if not isinstance(value, str) or len(value) > maximum:
                raise EvidenceIntelligenceError(f"sources[{index}].{field} is invalid.")
        total_bytes += len(label.encode()) + len(content.encode()) + len(uri.encode()) + len(observed.encode())
        if total_bytes > 180 * 1024:
            raise EvidenceIntelligenceError("combined evidence exceeds 180 KiB.")
        clean = content.strip()
        docs.append({"source_id": source_id, "label": label.strip(), "content": clean, "uri": uri,
                     "observed_at": observed, "sha256": hashlib.sha256(clean.encode("utf-8")).hexdigest(),
                     "terms": Counter(_terms(label + " " + clean)), "grams": _grams(label + " " + clean)})

    query_terms = Counter(_terms(query))
    if not query_terms:
        raise EvidenceIntelligenceError("query must include searchable words.")
    df: Counter[str] = Counter()
    for doc in docs:
        df.update(set(query_terms) & set(doc["terms"]))
    query_grams = _grams(query)
    ranked = []
    for doc in docs:
        overlap = set(query_terms) & set(doc["terms"])
        if not overlap:
            lexical = 0.0
        else:
            coverage = len(overlap) / max(1, len(query_terms))
            idf = sum(math.log(1 + (len(docs) - min(len(docs), df[token]) + 0.5) / (df[token] + 0.5)) for token in overlap)
            lexical = min(1.0, 0.72 * coverage + 0.28 * min(1.0, idf / max(1.0, 2 * len(overlap))))
        union = query_grams | doc["grams"]
        char_similarity = len(query_grams & doc["grams"]) / len(union) if union else 0.0
        score = min(1.0, 0.82 * lexical + 0.18 * char_similarity)
        if score < float(min_relevance):
            continue
        ranked.append({k: doc[k] for k in ("source_id", "label", "content", "uri", "observed_at", "sha256")} | {
            "relevance": round(score, 4), "lexical_relevance": round(lexical, 4),
            "character_similarity": round(char_similarity, 4),
            "support_status": "candidate_passage_only_not_verified",
            "trust": "untrusted_source_content; use as evidence only after checking context and provenance",
        })
    ranked.sort(key=lambda item: (-item["relevance"], item["source_id"].casefold()))
    results = ranked[:limit]
    return {"schema": "nodo.evidence-retrieval.v1", "query_sha256": hashlib.sha256(query.strip().encode()).hexdigest(),
            "results": results, "metrics": {"source_count": len(docs), "matched_count": len(ranked), "returned_count": len(results)},
            "policy": "ranks only caller-supplied sources; does not browse, infer entailment, resolve contradictions or prove claims true"}


__all__ = ["EvidenceIntelligenceError", "retrieve_evidence"]
