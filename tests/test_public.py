"""Public smoke tests for fetch metadata gating."""

from __future__ import annotations

import pytest

from fetchgate import (
    check_method,
    check_mode,
    dest_kind,
    evaluate,
    gate_state,
    isolation_policy,
    parse_metadata,
    site_rank,
)

NAV = "site=cross-site; dest=document; mode=navigate; method=get"
CORS = "site=cross-site; dest=document; mode=cors; method=post"


def held(stage, reason, state=None):
    return {"verdict": "none", "stage": stage, "reason": reason, "kind": None, "state": state}


def test_metadata_record_is_strict() -> None:
    parsed = parse_metadata("Site=Cross-Site; Dest=Document; Mode=Navigate; Method=POST")
    assert parsed == {
        "site": "cross-site",
        "dest": "document",
        "mode": "navigate",
        "method": "post",
    }
    with pytest.raises(ValueError):
        parse_metadata(NAV + "; site=none")
    with pytest.raises(ValueError):
        parse_metadata(NAV + "; user=1")
    with pytest.raises(ValueError):
        parse_metadata("site=cross-site; dest=document; mode=navigate")
    with pytest.raises(ValueError):
        parse_metadata("site=cross-site; dest=; mode=navigate; method=get")


def test_site_and_dest_classification() -> None:
    ranks = [site_rank(name) for name in ("same-origin", "same-site", "cross-site", "none")]
    assert ranks == [0, 1, 2, 3]
    assert dest_kind("document") == "active"
    assert dest_kind("empty") == "passive"
    assert dest_kind("font") == "passive"
    for bad in ("cross site", "", "same_origin"):
        with pytest.raises(ValueError):
            site_rank(bad)
    for bad in ("manifest", "", "doc"):
        with pytest.raises(ValueError):
            dest_kind(bad)


def test_mode_and_method_validation() -> None:
    assert check_mode("NO-CORS") == "no-cors"
    assert check_mode("websocket") == "websocket"
    assert check_method("POST") == "post"
    assert check_method("head") == "head"
    for bad in ("nav", "", "navigate2"):
        with pytest.raises(ValueError):
            check_mode(bad)
    for bad in ("trace", "", "fetch"):
        with pytest.raises(ValueError):
            check_method(bad)


def test_policy_precedence() -> None:
    assert isolation_policy("cross-site", "document", "navigate", "get") == "allow"
    assert isolation_policy("cross-site", "image", "navigate", "get") == "isolate"
    assert isolation_policy("cross-site", "document", "cors", "post") == "block"
    assert isolation_policy("cross-site", "document", "cors", "head") == "isolate"
    assert isolation_policy("same-site", "image", "no-cors", "get") == "isolate"
    assert isolation_policy("same-site", "image", "cors", "get") == "allow"
    assert isolation_policy("none", "document", "navigate", "get") == "block"


def test_state_machine_and_pipeline() -> None:
    assert gate_state("observed", "enforce") == "enforced"
    assert gate_state("enforced", "report") == "reported"
    assert gate_state("reported", "close") == "closed"
    for event in ("enforce", "report", "close"):
        with pytest.raises(ValueError):
            gate_state("closed", event)
    with pytest.raises(ValueError):
        gate_state("observed", "close")
    assert evaluate(NAV, {"state": "observed", "event": "enforce"}) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "kind": "active",
        "state": "enforced",
    }
    assert evaluate(CORS, {"state": "enforced", "event": "report"}) == held(
        "policy", "blocked", state="enforced")
    assert evaluate(NAV, {"state": "observed", "event": "report"}) == held(
        "state", "bad_transition", state="observed")