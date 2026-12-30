"""Fingerprint similarity evaluation utilities.

This module scores synthetic or collected labeled pairs so calibration changes
can be measured. Results from synthetic fixtures are NOT real-world accuracy
benchmarks; they only test that the intended behavior holds for known cases.

It reports: true positives, true negatives, false positives, false negatives,
precision, recall, F1, false-positive rate, false-negative rate and the
confusion matrix. The positive class means "same device" for the chosen
similarity threshold. Browser similarity is probabilistic and never proof of
physical-device identity.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any, Iterable

from .config import AntiAltConfig
from .fingerprint import build_fingerprint_observation, parse_fingerprint_payload
from .similarity import compare_fingerprints

UTC = dt.timezone.utc


@dataclass
class EvaluationCase:
    name: str
    category: str
    payload_a: Any
    payload_b: Any
    same_device: bool
    user_agent_a: str = ""
    user_agent_b: str = ""
    timezone_a: str | None = None
    timezone_b: str | None = None
    note: str = ""


@dataclass
class CaseResult:
    name: str
    category: str
    expected: bool
    predicted: bool
    confidence: float
    conflicts: bool
    privacy_protected: bool
    correct: bool
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "expected": self.expected,
            "predicted": self.predicted,
            "confidence": round(self.confidence, 4),
            "conflicts": self.conflicts,
            "privacy_protected": self.privacy_protected,
            "correct": self.correct,
            "note": self.note,
        }


@dataclass
class EvaluationReport:
    threshold: float
    total: int = 0
    true_positives: int = 0
    true_negatives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    cases: list[CaseResult] = field(default_factory=list)

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return (self.true_positives / denom) if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.false_negatives
        return (self.true_positives / denom) if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0

    @property
    def false_positive_rate(self) -> float:
        denom = self.false_positives + self.true_negatives
        return (self.false_positives / denom) if denom else 0.0

    @property
    def false_negative_rate(self) -> float:
        denom = self.false_negatives + self.true_positives
        return (self.false_negatives / denom) if denom else 0.0

    @property
    def accuracy(self) -> float:
        return ((self.true_positives + self.true_negatives) / self.total) if self.total else 0.0

    def confusion_matrix(self) -> dict[str, int]:
        return {
            "true_positive": self.true_positives,
            "false_positive": self.false_positives,
            "true_negative": self.true_negatives,
            "false_negative": self.false_negatives,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "threshold": self.threshold,
            "total": self.total,
            "confusion_matrix": self.confusion_matrix(),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "false_negative_rate": round(self.false_negative_rate, 4),
            "accuracy": round(self.accuracy, 4),
            "cases": [case.to_dict() for case in self.cases],
        }


def pair_confidence(
    case: EvaluationCase,
    *,
    pepper: str = "evaluation-pepper-not-for-production",
    config: AntiAltConfig | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Return similarity details for one labeled pair."""
    cfg = config or AntiAltConfig()
    current_time = now or dt.datetime.now(UTC)
    expires = current_time + dt.timedelta(days=1)
    parsed_a = parse_fingerprint_payload(case.payload_a, user_agent=case.user_agent_a, timezone=case.timezone_a)
    parsed_b = parse_fingerprint_payload(case.payload_b, user_agent=case.user_agent_b, timezone=case.timezone_b)
    obs_a = build_fingerprint_observation(
        pepper, parsed_a, discord_id=1, verification_id="eval-a", observed_at=current_time, expires_at=expires
    )
    obs_b = build_fingerprint_observation(
        pepper, parsed_b, discord_id=2, verification_id="eval-b", observed_at=current_time, expires_at=expires
    )
    result = compare_fingerprints(obs_a, obs_b, cfg.similarity)
    return {
        "confidence": float(result.confidence),
        "conflicts": bool(result.conflicts),
        "privacy_protected": bool(result.privacy_protected),
        "uncertainty": list(result.uncertainty),
        "parsed_a_valid": parsed_a.valid,
        "parsed_b_valid": parsed_b.valid,
    }


def evaluate_cases(
    cases: Iterable[EvaluationCase],
    *,
    threshold: float = 0.45,
    config: AntiAltConfig | None = None,
    require_no_conflicts: bool = True,
) -> EvaluationReport:
    """Evaluate labeled cases at a confidence threshold.

    A pair predicts "same device" when confidence >= threshold. When
    ``require_no_conflicts`` is true, a pair with contradictions is not
    predicted positive even above the threshold.
    """
    report = EvaluationReport(threshold=float(threshold))
    for case in cases:
        details = pair_confidence(case, config=config)
        predicted = details["confidence"] >= threshold and not (require_no_conflicts and details["conflicts"])
        result = CaseResult(
            name=case.name,
            category=case.category,
            expected=bool(case.same_device),
            predicted=bool(predicted),
            confidence=details["confidence"],
            conflicts=details["conflicts"],
            privacy_protected=details["privacy_protected"],
            correct=bool(predicted) == bool(case.same_device),
            note=case.note,
        )
        report.cases.append(result)
        report.total += 1
        if result.expected and result.predicted:
            report.true_positives += 1
        elif result.expected and not result.predicted:
            report.false_negatives += 1
        elif not result.expected and result.predicted:
            report.false_positives += 1
        else:
            report.true_negatives += 1
    return report
