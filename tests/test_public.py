"""Public smoke tests for MTA-STS policy handling."""

from __future__ import annotations

import pytest

from mtasts import (
    evaluate,
    is_fresh,
    mx_matches,
    parse_policy,
    parse_policy_id,
    validate_mx,
)


def policy_text(mode="enforce", mx=("mx1.example.com",), max_age=86400, version="STSv1", extra=()):
    lines = [f"version: {version}", f"mode: {mode}"]
    lines += [f"mx: {item}" for item in mx]
    lines.append(f"max_age: {max_age}")
    lines += list(extra)
    return "\n".join(lines)


def test_policy_fields_are_ordered_and_bounded() -> None:
    policy = parse_policy(policy_text())
    assert policy["mode"] == "enforce"
    assert policy["max_age"] == 86400
    assert policy["mx"] == ("mx1.example.com",)
    assert parse_policy("# comment\n\n" + policy_text())["mode"] == "enforce"
    with pytest.raises(ValueError):
        parse_policy("mode: enforce\nversion: STSv1\nmx: mx1.example.com\nmax_age: 86400")
    with pytest.raises(ValueError):
        parse_policy(policy_text(max_age=31557601))
    with pytest.raises(ValueError):
        parse_policy(policy_text(mode="bogus"))
    with pytest.raises(ValueError):
        parse_policy(policy_text(mode="testing", extra=("mode: enforce",)))
    with pytest.raises(ValueError):
        parse_policy(policy_text(mx=()))
    assert parse_policy(policy_text(max_age=0))["max_age"] == 0
    assert parse_policy(policy_text(version="stsv1"))["version"] == "STSv1"


def test_policy_id_shape() -> None:
    assert parse_policy_id("v=STSv1; id=20260101T000000") == {
        "v": "STSv1",
        "id": "20260101T000000",
    }
    with pytest.raises(ValueError):
        parse_policy_id("v=STSv2; id=abc")
    with pytest.raises(ValueError):
        parse_policy_id("v=STSv1; id=")
    with pytest.raises(ValueError):
        parse_policy_id("v=STSv1; id=" + "a" * 33)
    with pytest.raises(ValueError):
        parse_policy_id("v=STSv1; id=has space")
    with pytest.raises(ValueError):
        parse_policy_id("v=STSv1; id=a; id=b")


def test_mx_patterns_and_wildcards() -> None:
    assert validate_mx(" MX1.Example.COM ") == "mx1.example.com"
    assert validate_mx("*.example.com") == "*.example.com"
    for bad in ("a.*.example.com", "*.com", "*", "mx1", "mx1..example.com"):
        with pytest.raises(ValueError):
            validate_mx(bad)
    assert mx_matches("*.example.com", "mx1.example.com") is True
    assert mx_matches("*.example.com", "a.b.example.com") is False
    assert mx_matches("*.example.com", "badexample.com") is False
    assert mx_matches("*.example.com", "example.com") is False
    assert mx_matches("mx1.example.com", "MX1.example.com") is True


def test_freshness_boundary() -> None:
    assert is_fresh(86400, 0) is True
    assert is_fresh(86400, 86399) is True
    assert is_fresh(86400, 86400) is False
    assert is_fresh(0, 0) is False
    with pytest.raises(ValueError):
        is_fresh(100, -1)
    with pytest.raises(ValueError):
        is_fresh(100, True)


def test_evaluate_modes_and_order() -> None:
    session = {"mx": "mx1.example.com", "age": 10}
    assert evaluate(policy_text(), session) == {
        "result": "enforce",
        "stage": "settle",
        "reason": "",
        "mode": "enforce",
        "matched": "mx1.example.com",
    }
    assert evaluate(policy_text(mode="testing"), session)["result"] == "testing"
    assert evaluate(policy_text(mode="none"), session) == {
        "result": "bypass",
        "stage": "settle",
        "reason": "",
        "mode": "none",
        "matched": None,
    }
    stale = evaluate(policy_text(), {"mx": "mx1.example.com", "age": 86400})
    assert stale["result"] == "fail"
    assert stale["stage"] == "freshness"
    assert stale["reason"] == "stale"
    miss = evaluate(policy_text(), {"mx": "mx2.example.com", "age": 10})
    assert miss["result"] == "fail"
    assert miss["reason"] == "mx"
    assert miss["matched"] is None
    both = evaluate(policy_text(), {"mx": "mx2.example.com", "age": 86400})
    assert both["reason"] == "stale"