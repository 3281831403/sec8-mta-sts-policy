"""Public interface for the sec8-mta-sts-policy exercise."""

from .policy import (
    MAX_AGE_LIMIT,
    MODES,
    STS_VERSION,
    evaluate,
    is_fresh,
    mx_matches,
    parse_policy,
    parse_policy_id,
    validate_mx,
)

__all__ = [
    "STS_VERSION",
    "MODES",
    "MAX_AGE_LIMIT",
    "parse_policy",
    "parse_policy_id",
    "validate_mx",
    "mx_matches",
    "is_fresh",
    "evaluate",
]