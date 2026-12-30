"""Platform monitoring: structured logging, metrics, health, alerts, Sentry."""

from .logging_setup import (
    bind_request_context,
    clear_request_context,
    configure_logging,
    get_logger,
)
from .metrics import (
    REGISTRY,
    render_metrics,
    record_db_connection_failure,
    record_db_query,
    record_provider_result,
    record_rate_limit_rejection,
    record_verification_outcome,
    update_runtime_gauges,
)

__all__ = [
    "REGISTRY",
    "bind_request_context",
    "clear_request_context",
    "configure_logging",
    "get_logger",
    "record_db_connection_failure",
    "record_db_query",
    "record_provider_result",
    "record_rate_limit_rejection",
    "record_verification_outcome",
    "render_metrics",
    "update_runtime_gauges",
]
