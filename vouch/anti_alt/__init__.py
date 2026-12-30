"""Provider-independent anti-alt detection engine.

This package does not call external IP intelligence providers. It evaluates
browser/device signals, internal network observations and account history
using probabilistic, explainable evidence.
"""

from .config import AntiAltConfig, SimilarityConfig
from .correlation import (
    DECISION_HIGH_RISK,
    DECISION_LOW_RISK,
    DECISION_MANUAL_REVIEW,
    DECISION_STRONG_ALT_EVIDENCE,
    DECISION_SUSPICIOUS,
    AntiAltResult,
    CorrelationInput,
    DeviceLink,
    NetworkLink,
    evaluate_correlation,
)

__all__ = [
    "AntiAltResult",
    "CorrelationInput",
    "DeviceLink",
    "NetworkLink",
    "evaluate_correlation",
]
from .fingerprint import (
    CURRENT_FINGERPRINT_VERSION,
    ParsedFingerprint,
    FingerprintPayloadError,
    parse_fingerprint_payload,
    build_fingerprint_observation,
    derive_fingerprint_hashes,
)
from .models import (
    Evidence,
    FingerprintObservation,
    NetworkObservation,
    RelationshipRecord,
    SignalValue,
)
from .similarity import SimilarityResult, compare_fingerprints, evaluate_history

__all__ = [
    "AntiAltConfig",
    "SimilarityConfig",
    "CURRENT_FINGERPRINT_VERSION",
    "DECISION_HIGH_RISK",
    "DECISION_LOW_RISK",
    "DECISION_MANUAL_REVIEW",
    "DECISION_STRONG_ALT_EVIDENCE",
    "DECISION_SUSPICIOUS",
    "AntiAltResult",
    "CorrelationInput",
    "DeviceLink",
    "NetworkLink",
    "FingerprintPayloadError",
    "ParsedFingerprint",
    "parse_fingerprint_payload",
    "build_fingerprint_observation",
    "derive_fingerprint_hashes",
    "Evidence",
    "FingerprintObservation",
    "NetworkObservation",
    "RelationshipRecord",
    "SignalValue",
    "SimilarityResult",
    "compare_fingerprints",
    "evaluate_history",
]
