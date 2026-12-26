"""Claim-to-source mapping with conservative labels; never asserts entailment."""
from __future__ import annotations

import hashlib
from typing import Any

from .evidence_intelligence import EvidenceIntelligenceError, retrieve_evidence


class ClaimAuditError(ValueError):
    pass


def build_claim_evidence_map(claims: Any, sources: Any, *, limit_per_claim: Any = 5,
                             min_relevance: Any = 0.08) -> dict[str, Any]:
    if not isinstance(claims, list) or not 1 <= len(claims) <= 20:
        raise ClaimAuditError("claims must contain 1-20 claim objects.")
    if not isinstance(sources, list) or not 1 <= len(sources) <= 40:
        raise ClaimAuditError("sources must contain 1-40 source objects.")
    if isinstance(limit_per_claim, bool) or not isinstance(limit_per_claim, int) or not 1 <= limit_per_claim <= 8:
        raise ClaimAuditError("limit_per_claim must be from 1 to 8.")
    if isinstance(min_relevance, bool) or not isinstance(min_relevance, (int, float)) or not 0 <= min_relevance <= 1:
        raise ClaimAuditError("min_relevance must be between 0 and 1.")
    normalized_claims: list[dict[str, str]] = []
    seen: set[str] = set()
    total_claim_bytes = 0
    for index, claim in enumerate(claims):
        if not isinstance(claim, dict) or set(claim) - {"claim_id", "text"} or not {"claim_id", "text"} <= set(claim):
            raise ClaimAuditError(f"claims[{index}] must contain only claim_id and text.")
        claim_id, text = claim["claim_id"], claim["text"]
        if not isinstance(claim_id, str) or not claim_id.strip() or len(claim_id) > 64:
            raise ClaimAuditError(f"claims[{index}].claim_id is invalid or duplicated.")
        claim_id = claim_id.strip()
        if claim_id in seen:
            raise ClaimAuditError(f"claims[{index}].claim_id is invalid or duplicated.")
        if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > 2000:
            raise ClaimAuditError(f"claims[{index}].text must be non-empty and at most 2 KiB.")
        seen.add(claim_id)
        total_claim_bytes += len(text.encode("utf-8"))
        normalized_claims.append({"claim_id": claim_id.strip(), "text": text.strip()})
    if total_claim_bytes > 24000:
        raise ClaimAuditError("combined claims exceed 24 KiB.")
    # Validate total payload before repeatedly applying the bounded source retriever.
    try:
        source_validation = retrieve_evidence("source validation", sources, limit=1, min_relevance=0)
    except EvidenceIntelligenceError as exc:
        raise ClaimAuditError(str(exc)) from exc
    source_ids = [item.get("source_id", f"source-{index + 1}") for index, item in enumerate(sources)]
    if any(not isinstance(source_id, str) or not source_id.strip() for source_id in source_ids):
        raise ClaimAuditError("source IDs must be non-empty strings.")
    if len(source_ids) != len(set(source_ids)):
        raise ClaimAuditError("source IDs must be unique so citations remain unambiguous.")
    rows = []
    for claim in normalized_claims:
        try:
            result = retrieve_evidence(claim["text"], sources, limit=limit_per_claim, min_relevance=float(min_relevance))
        except EvidenceIntelligenceError as exc:
            raise ClaimAuditError(f"claim {claim['claim_id']}: {exc}") from exc
        candidates = [{k: item[k] for k in ("source_id", "label", "uri", "observed_at", "sha256", "relevance")} for item in result["results"]]
        rows.append({"claim_id": claim["claim_id"], "claim_sha256": hashlib.sha256(claim["text"].encode("utf-8")).hexdigest(),
                     "candidate_sources": candidates,
                     "status": "candidate_sources_found" if candidates else "no_candidate_source_found",
                     "next_step": "Reviewer must inspect full source and record support/contradiction/insufficiency" if candidates else "Retrieve additional sources or mark claim unverified"})
    return {"schema": "nodo.claim-evidence-map.v1", "claims": rows,
            "metrics": {"claim_count": len(rows), "claims_with_candidate_sources": sum(bool(r["candidate_sources"]) for r in rows),
                        "source_count": source_validation["metrics"]["source_count"]},
            "review_contract": {"allowed_review_states": ["supported", "contradicted", "insufficient", "not_applicable"],
                                "required_fields": ["claim_id", "review_state", "source_ids", "reviewer_rationale"],
                                "rule": "A model-generated judgment is still a reviewer assertion; high-impact claims require independent source inspection."},
            "limitations": ["Lexical/character matching only; no semantic entailment or automatic contradiction detection.",
                             "Returned source IDs are candidate leads, not proof.",
                             "No network access: only caller-supplied sources are considered."]}


__all__ = ["ClaimAuditError", "build_claim_evidence_map"]
