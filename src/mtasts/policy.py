"""MTA-STS policy parsing, freshness checks and MX pattern matching.

The policy file is a small ``key: value`` document.  ``version`` must be the
first field and carry ``STSv1``, ``mode`` is one of enforce, testing or none,
``max_age`` is a lifetime in seconds up to 31557600, and at least one ``mx``
line is required.  An MX pattern may use ``*`` as its whole leftmost label, and
that wildcard covers exactly one label.  A cached policy is fresh only while the
age is strictly below ``max_age``.
"""

from __future__ import annotations

import string

STS_VERSION = "STSv1"
MODES = ("enforce", "testing", "none")
MAX_AGE_LIMIT = 31557600
MAX_HOST = 253
_MAX_LABEL = 63
_DIGITS = set(string.digits)
_ID = set(string.ascii_letters + string.digits)
_HOST = set(string.ascii_lowercase + string.digits + "-")
_ERROR = "invalid mta sts policy"


def parse_policy(text):
    """Parse a policy document into its mode, lifetime and MX list."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    order = []
    mxs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key == "mx":
            mxs.append(value)
            continue
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        order.append(key)
    if not order:
        raise ValueError(_ERROR)
    if order[0] != "version":
        raise ValueError(_ERROR)
    if "version" not in fields:
        raise ValueError(_ERROR)
    if fields["version"].strip().lower() != STS_VERSION.lower():
        raise ValueError(_ERROR)
    mode = fields.get("mode", "").lower()
    if mode not in MODES:
        raise ValueError(_ERROR)
    age_text = fields.get("max_age", "")
    if not age_text or not set(age_text) <= _DIGITS:
        raise ValueError(_ERROR)
    max_age = int(age_text)
    if max_age < 0 or max_age > MAX_AGE_LIMIT:
        raise ValueError(_ERROR)
    if not mxs:
        raise ValueError(_ERROR)
    hosts = []
    for host in mxs:
        hosts.append(validate_mx(host))
    return {"version": STS_VERSION, "mode": mode, "max_age": max_age, "mx": tuple(hosts)}


def parse_policy_id(text):
    """Parse the _mta-sts TXT value: STSv1 plus a short alphanumeric id."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    tags = {}
    order = []
    for part in text.split(";"):
        part = part.strip()
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in tags:
            raise ValueError(_ERROR)
        tags[key] = value
        order.append(key)
    if not order or order[0] != "v":
        raise ValueError(_ERROR)
    if tags.get("v") != STS_VERSION:
        raise ValueError(_ERROR)
    identifier = tags.get("id", "")
    if not identifier or not 1 <= len(identifier) <= 32:
        raise ValueError(_ERROR)
    if not set(identifier) <= _ID:
        raise ValueError(_ERROR)
    return {"v": STS_VERSION, "id": identifier}


def validate_mx(host):
    """Return a lower case MX host; a wildcard may only replace the left label."""
    if not isinstance(host, str):
        raise ValueError(_ERROR)
    value = host.strip().lower()
    if not value or len(value) > MAX_HOST:
        raise ValueError(_ERROR)
    labels = value.split(".")
    if labels[0] == "*":
        labels = labels[1:]
        if not labels:
            raise ValueError(_ERROR)
    elif any(label == "*" for label in labels):
        raise ValueError(_ERROR)
    if len(labels) < 2:
        raise ValueError(_ERROR)
    for label in labels:
        if not 1 <= len(label) <= _MAX_LABEL:
            raise ValueError(_ERROR)
        if not set(label) <= _HOST:
            raise ValueError(_ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(_ERROR)
    return value


def mx_matches(pattern, host):
    """Return True when host matches pattern, a wildcard covering one label."""
    left = validate_mx(pattern)
    right = str(host).strip().lower()
    if left == right:
        return True
    if left.startswith("*."):
        base = left[2:]
        if not right.endswith("." + base):
            return False
        prefix = right[: -(len(base) + 1)]
        return prefix != "" and "." not in prefix
    return False


def is_fresh(max_age, age):
    """Return True while age is strictly inside the policy lifetime."""
    if isinstance(age, bool) or not isinstance(age, int):
        raise ValueError(_ERROR)
    if age < 0:
        raise ValueError(_ERROR)
    return age < int(max_age)


def evaluate(text, session):
    """Run parse, mode, freshness, mx and settle in that order."""
    result = {
        "result": "fail",
        "stage": "parse",
        "reason": "malformed",
        "mode": None,
        "matched": None,
    }
    try:
        policy = parse_policy(text)
    except (ValueError, TypeError):
        return result
    mode = policy["mode"]
    result["mode"] = mode
    result["stage"] = "mode"
    if mode == "none":
        result["result"] = "bypass"
        result["stage"] = "settle"
        result["reason"] = ""
        return result
    result["stage"] = "freshness"
    result["reason"] = "stale"
    try:
        fresh = is_fresh(policy["max_age"], session["age"])
    except (ValueError, KeyError, TypeError):
        return result
    if not fresh:
        return result
    result["stage"] = "mx"
    result["reason"] = "mx"
    host = str(session.get("mx", "")).strip().lower()
    for pattern in policy["mx"]:
        if mx_matches(pattern, host):
            result["matched"] = pattern
            result["result"] = "testing" if mode == "testing" else "enforce"
            result["stage"] = "settle"
            result["reason"] = ""
            return result
    return result
