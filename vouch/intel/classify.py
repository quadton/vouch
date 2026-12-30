"""Evidence-based classification and decision engine.

Separates independent classification categories, weights evidence by type and
reliability, tracks provider independence and maps provider results to explicit
intelligence states. It never collapses everything into one ``is_bad_ip`` flag.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from .base import (
    Assessment,
    CLASS_CONFIRMED_PROXY,
    CLASS_CONFIRMED_TOR,
    CLASS_CONFIRMED_VPN,
    CLASS_CORPORATE,
    CLASS_EDUCATION,
    CLASS_HOSTING,
    CLASS_MOBILE,
    CLASS_PROBABLE_PROXY,
    CLASS_PROBABLE_VPN,
    CLASS_PUBLIC_WIFI,
    CLASS_RESIDENTIAL,
    CLASS_RESIDENTIAL_PROXY_SUSPICION,
    CLASS_UNKNOWN,
    EVIDENCE_ASN_INFERENCE,
    EVIDENCE_DIRECT_PROVIDER,
    EVIDENCE_FEED,
    Evidence,
    IPInfo,
    PROBABLE_CLASSES,
    PROHIBITED_CLASSES,
    ProviderResult,
    STATE_CONFIRMED_CLEAN,
    STATE_CONFIRMED_PROHIBITED,
    STATE_INVALID_INPUT,
    STATE_SUSPICIOUS,
    STATE_UNAVAILABLE,
    STATE_UNKNOWN,
    STATUS_INVALID_INPUT,
    STATUS_OK,
)

# Direct evidence must reach these thresholds to support a mandatory rejection.
CONFIRMED_MIN_CONFIDENCE = 0.7
CONFIRMED_MIN_RELIABILITY = 0.7
PROBABLE_MIN_CONFIDENCE = 0.45
PROBABLE_MIN_RELIABILITY = 0.45
CONTEXT_MIN_CONFIDENCE = 0.65

_PROHIBITED_MAP = {
    CLASS_CONFIRMED_VPN: "vpn",
    CLASS_CONFIRMED_PROXY: "proxy",
    CLASS_CONFIRMED_TOR: "tor",
}


def _result_evidence(result: ProviderResult) -> list[Evidence]:
    """Copy evidence and synthesize it from explicit booleans when absent."""
    evidence: list[Evidence] = []
    for item in result.evidence:
        if item.provider_family == "" or item.provider_family is None:
            item = replace(item, provider_family=result.dataset_family or result.provider)
        evidence.append(item)
    have = {item.category for item in evidence}
    family = result.dataset_family or result.provider

    def add_if(category: str, present: bool | None, detail: str, confidence: float = 0.85) -> None:
        if present is True and category not in have:
            evidence.append(
                Evidence(
                    category=category,
                    source=result.provider,
                    provider_family=family,
                    confidence=confidence,
                    reliability=confidence,
                    freshness="fresh",
                    evidence_type=EVIDENCE_DIRECT_PROVIDER,
                    detail=detail,
                    observed_at=result.queried_at,
                )
            )
            have.add(category)

    add_if(CLASS_CONFIRMED_VPN, result.vpn, "vpn field")
    add_if(CLASS_CONFIRMED_PROXY, result.proxy, "proxy field")
    add_if(CLASS_CONFIRMED_TOR, result.tor, "tor field")
    if result.residential_proxy is True:
        add_if(CLASS_CONFIRMED_PROXY, True, "residential proxy field", 0.85)
        add_if(CLASS_RESIDENTIAL_PROXY_SUSPICION, True, "residential proxy field", 0.8)
    add_if(CLASS_HOSTING, result.hosting, "hosting field", 0.72)
    add_if(CLASS_MOBILE, result.mobile_carrier, "mobile carrier field", 0.65)

    # Context from explicit provider connection type / organization type.
    ctype = (result.connection_type or "").lower()
    org = f"{result.asn_org} {result.isp}".lower()
    if not ctype:
        if "mobile" in org or "cellular" in org or "wireless" in org:
            ctype = "mobile"
        elif any(word in org for word in ("university", "college", "school", "academic")):
            ctype = "education"
        elif any(
            word in org for word in ("hosting", "datacenter", "data center", "cloud", "vps", "server")
        ) and family not in {"fake", "outage"}:
            ctype = "hosting"
        elif any(word in org for word in ("broadband", "cable", "fiber", "dsl", "telecom", "internet service")):
            ctype = "residential"
    if ctype and not (have & {CLASS_MOBILE, CLASS_EDUCATION, CLASS_CORPORATE, CLASS_HOSTING, CLASS_RESIDENTIAL}):
        mapping = {
            "mobile": CLASS_MOBILE,
            "cellular": CLASS_MOBILE,
            "education": CLASS_EDUCATION,
            "university": CLASS_EDUCATION,
            "business": CLASS_CORPORATE,
            "corporate": CLASS_CORPORATE,
            "government": CLASS_CORPORATE,
            "hosting": CLASS_HOSTING,
            "datacenter": CLASS_HOSTING,
            "isp": CLASS_RESIDENTIAL,
            "residential": CLASS_RESIDENTIAL,
            "broadband": CLASS_RESIDENTIAL,
        }
        category = mapping.get(ctype)
        if category:
            # Weak ASN/org inference. Never a VPN verdict and never enough for
            # a mandatory rejection.
            inferred = Evidence(
                category=category,
                source=result.provider,
                provider_family=f"{family}:asn",
                confidence=0.5,
                reliability=0.5,
                freshness="fresh",
                evidence_type=EVIDENCE_ASN_INFERENCE,
                detail=f"contextual network type {ctype}",
                observed_at=result.queried_at,
            )
            if category not in have:
                evidence.append(inferred)
                have.add(category)
    return evidence


def _confirmed_ok(
    item: Evidence,
    min_confidence: float = CONFIRMED_MIN_CONFIDENCE,
    min_reliability: float = CONFIRMED_MIN_RELIABILITY,
) -> bool:
    if item.freshness == "expired":
        return False
    if item.evidence_type not in (EVIDENCE_DIRECT_PROVIDER, EVIDENCE_FEED):
        return False
    return item.confidence >= min_confidence and item.reliability >= min_reliability


def _probable_ok(
    item: Evidence,
    min_confidence: float = PROBABLE_MIN_CONFIDENCE,
    min_reliability: float = PROBABLE_MIN_RELIABILITY,
) -> bool:
    if item.freshness == "expired":
        return False
    if item.evidence_type == "weak_heuristic":
        return False
    return item.confidence >= min_confidence and item.reliability >= min_reliability


def classify_results(
    results: list[ProviderResult],
    *,
    confirmed_min_confidence: float = CONFIRMED_MIN_CONFIDENCE,
    probable_min_confidence: float = PROBABLE_MIN_CONFIDENCE,
) -> Assessment:
    """Turn normalized provider results into one explicit assessment.

    Confidence thresholds are configurable but bounded by reliability and
    evidence type: weak heuristics and ASN inference can never become a
    mandatory rejection regardless of threshold.
    """
    confirmed_min_confidence = max(0.0, min(1.0, float(confirmed_min_confidence)))
    probable_min_confidence = max(0.0, min(1.0, float(probable_min_confidence)))
    usable = [r for r in results if r.status == STATUS_OK]
    failed = [r for r in results if r.status != STATUS_OK]

    if not results:
        return Assessment(state=STATE_UNKNOWN, classifications=[CLASS_UNKNOWN], notes=["no providers configured"])

    all_evidence: list[Evidence] = []
    for result in usable:
        all_evidence.extend(_result_evidence(result))

    # Independent corroboration: another distinct dataset family reported the
    # same category. Two endpoints with the same family never corroborate.
    by_category: dict[str, set[str]] = {}
    for item in all_evidence:
        by_category.setdefault(item.category, set()).add(item.provider_family)
    marked: list[Evidence] = []
    for item in all_evidence:
        corroborated = len(by_category.get(item.category, set())) > 1
        marked.append(replace(item, corroborated=corroborated))
    all_evidence = marked

    confirmed_evidence = [
        item
        for item in all_evidence
        if item.category in PROHIBITED_CLASSES and _confirmed_ok(item, confirmed_min_confidence)
    ]
    probable_evidence = [
        item
        for item in all_evidence
        if item.category in PROBABLE_CLASSES and _probable_ok(item, probable_min_confidence)
    ]
    # Explicit provider classifications below the confirmed threshold (for
    # example a low MaxMind anonymizer_confidence) are still suspicious and
    # must go to review, but they never trigger the mandatory rejection.
    weak_confirmed = [
        item
        for item in all_evidence
        if item.category in PROHIBITED_CLASSES
        and not _confirmed_ok(item, confirmed_min_confidence)
        and _probable_ok(item, probable_min_confidence)
    ]
    context_evidence = [item for item in all_evidence if item.category not in PROHIBITED_CLASSES | PROBABLE_CLASSES]

    classifications: list[str] = []
    for category in (
        CLASS_CONFIRMED_VPN,
        CLASS_CONFIRMED_PROXY,
        CLASS_CONFIRMED_TOR,
    ):
        if any(item.category == category for item in confirmed_evidence):
            classifications.append(category)
    weak_map = {
        CLASS_CONFIRMED_VPN: CLASS_PROBABLE_VPN,
        CLASS_CONFIRMED_PROXY: CLASS_PROBABLE_PROXY,
        CLASS_CONFIRMED_TOR: "probable_tor",
    }
    weak_classes = {weak_map.get(item.category, CLASS_PROBABLE_PROXY) for item in weak_confirmed}
    for category in (
        CLASS_PROBABLE_VPN,
        CLASS_PROBABLE_PROXY,
        CLASS_RESIDENTIAL_PROXY_SUSPICION,
    ):
        if any(item.category == category for item in probable_evidence) or category in weak_classes:
            classifications.append(category)
    for extra in sorted(weak_classes - set(classifications)):
        classifications.append(extra)
    for category in (
        CLASS_HOSTING,
        CLASS_MOBILE,
        CLASS_RESIDENTIAL,
        CLASS_CORPORATE,
        CLASS_EDUCATION,
        CLASS_PUBLIC_WIFI,
    ):
        if any(item.category == category for item in context_evidence):
            classifications.append(category)
    if not classifications:
        classifications = [CLASS_UNKNOWN]

    families = sorted({(r.dataset_family or r.provider) for r in usable})
    independent_families = sorted(
        {
            item.provider_family
            for item in all_evidence
            if item.evidence_type in (EVIDENCE_DIRECT_PROVIDER, EVIDENCE_FEED)
        }
    )

    clean_families: set[str] = set()
    prohibited_families: set[str] = set()
    for result in usable:
        family = result.dataset_family or result.provider
        if result.privacy_available:
            if result.confirmed_prohibited:
                prohibited_families.add(family)
            elif result.vpn is False or result.proxy is False or result.tor is False:
                # Explicit negative privacy fields, not a missing field.
                clean_families.add(family)
    for item in confirmed_evidence:
        prohibited_families.add(item.provider_family)
    provider_disagreement = bool(prohibited_families and (clean_families - prohibited_families))

    flags: set[str] = set()
    if confirmed_evidence:
        for item in confirmed_evidence:
            flag = _PROHIBITED_MAP.get(item.category)
            if flag:
                flags.add(flag)
    strong_hosting = any(item.category == CLASS_HOSTING and item.confidence >= 0.6 for item in context_evidence)
    if strong_hosting:
        flags.add("hosting")

    info = IPInfo()
    for result in usable:
        info = info.merge(result.to_ipinfo())
    if not info.source:
        info.source = "+".join(families)

    providers_ok = [r.provider for r in usable]
    providers_failed = [
        f"{r.provider}:{r.status}" for r in failed if r.status not in (STATUS_INVALID_INPUT, "unsupported")
    ]

    if any(r.status == STATUS_INVALID_INPUT for r in results) and not usable:
        return Assessment(
            state=STATE_INVALID_INPUT,
            classifications=[CLASS_UNKNOWN],
            info=info,
            evidence=[],
            provider_results=results,
            providers_ok=providers_ok,
            providers_failed=providers_failed,
            provider_disagreement=False,
            independent_families=independent_families,
            notes=["invalid input"],
        )

    # A provider confirms clean only with explicit negative values for ALL
    # prohibited categories (VPN, proxy, Tor). A missing field is never clean.
    privacy_confirmed_clean = [
        r
        for r in usable
        if r.privacy_available
        and r.vpn is False
        and r.proxy is False
        and r.tor is False
        and not r.confirmed_prohibited
        and not any(
            item.category in (PROHIBITED_CLASSES | PROBABLE_CLASSES)
            for item in _result_evidence(r)
            if _probable_ok(item, probable_min_confidence)
        )
    ]

    risk_scores = [r.risk_score for r in usable if r.risk_score is not None]

    if confirmed_evidence:
        state = STATE_CONFIRMED_PROHIBITED
        notes = ["confirmed prohibited connection"]
    elif probable_evidence or weak_confirmed:
        state = STATE_SUSPICIOUS
        notes = ["suspicious network evidence"]
    elif privacy_confirmed_clean:
        state = STATE_CONFIRMED_CLEAN
        notes = ["at least one privacy-capable provider returned explicit negative fields"]
        if providers_failed:
            notes.append("some optional/redundant providers were unavailable")
    elif failed and not privacy_confirmed_clean:
        state = STATE_UNAVAILABLE
        notes = ["no privacy-capable provider completed the check"]
    elif usable:
        state = STATE_UNKNOWN
        notes = ["provider response did not include enough privacy fields to confirm clean"]
    else:
        state = STATE_UNAVAILABLE
        notes = ["all providers unavailable"]

    if provider_disagreement:
        notes.append("provider disagreement recorded")

    return Assessment(
        state=state,
        classifications=classifications,
        flags=flags,
        info=info,
        evidence=all_evidence,
        provider_results=results,
        providers_ok=providers_ok,
        providers_failed=providers_failed,
        provider_disagreement=provider_disagreement,
        independent_families=independent_families,
        risk_score=max(risk_scores) if risk_scores else None,
        notes=notes,
    )


def assessment_summary(assessment: Assessment) -> dict[str, Any]:
    """Moderator-safe summary without raw addresses or provider secrets."""
    return {
        "state": assessment.state,
        "classifications": list(assessment.classifications),
        "provider_disagreement": assessment.provider_disagreement,
        "providers_ok": list(assessment.providers_ok),
        "providers_failed": list(assessment.providers_failed),
        "independent_families": list(assessment.independent_families),
        "evidence": [item.to_dict() for item in assessment.evidence[:20]],
        "risk_score": assessment.risk_score,
        "notes": list(assessment.notes),
    }
