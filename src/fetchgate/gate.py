"""Fetch metadata resource isolation policy.

A navigation request carries four mediator fields: the initiating site
relationship, the destination kind, the request mode and the HTTP method.
They are validated in order and folded into a single isolation verdict.
"""

from __future__ import annotations

SITE_RANK = {"same-origin": 0, "same-site": 1, "cross-site": 2, "none": 3}
DEST_KIND = {
    "document": "active",
    "iframe": "active",
    "script": "active",
    "style": "active",
    "worker": "active",
    "image": "passive",
    "audio": "passive",
    "video": "passive",
    "font": "passive",
    "empty": "passive",
}
MODES = ("navigate", "cors", "no-cors", "same-origin", "websocket")
METHODS = ("get", "head", "post", "put", "patch", "delete")
FIELDS = ("site", "dest", "mode", "method")
STATES = ("observed", "enforced", "reported", "closed")
EVENTS = ("enforce", "report", "close")
TERMINAL = ("closed",)
TRANSITIONS = {
    ("observed", "enforce"): "enforced",
    ("enforced", "report"): "reported",
    ("reported", "close"): "closed",
}
_ERROR = "invalid fetch metadata"


def parse_metadata(text):
    """Parse the four mediator fields; keys and values are lowercased."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    for item in text.split(";"):
        part = item.strip()
        if not part:
            raise ValueError(_ERROR)
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip().lower()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key not in FIELDS:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
    for name in FIELDS:
        if name not in fields:
            raise ValueError(_ERROR)
    return {name: fields[name] for name in FIELDS}


def site_rank(site):
    """Return the trust rank of the initiating site; lower is more trusted."""
    if not isinstance(site, str):
        raise ValueError(_ERROR)
    key = site.strip().lower()
    if key not in SITE_RANK:
        raise ValueError(_ERROR)
    return SITE_RANK[key]


def dest_kind(dest):
    """Return active or passive for a destination."""
    if not isinstance(dest, str):
        raise ValueError(_ERROR)
    key = dest.strip().lower()
    if key not in DEST_KIND:
        raise ValueError(_ERROR)
    return DEST_KIND[key]


def check_mode(mode):
    """Return the canonical request mode."""
    if not isinstance(mode, str):
        raise ValueError(_ERROR)
    key = mode.strip().lower()
    if key not in MODES:
        raise ValueError(_ERROR)
    return key


def check_method(method):
    """Return the canonical HTTP method."""
    if not isinstance(method, str):
        raise ValueError(_ERROR)
    key = method.strip().lower()
    if key not in METHODS:
        raise ValueError(_ERROR)
    return key


def isolation_policy(site, dest, mode, method):
    """Fold the four dimensions into allow, isolate or block."""
    rank = site_rank(site)
    kind = dest_kind(dest)
    mode = check_mode(mode)
    method = check_method(method)
    if rank == 3:
        return "block"
    if mode == "navigate" and kind == "active":
        return "allow"
    if rank == 2 and kind == "active" and method not in ("get", "head"):
        return "block"
    if rank == 2:
        return "isolate"
    if rank == 1:
        return "allow" if mode == "cors" else "isolate"
    return "allow"


def gate_state(state, event):
    """Advance the gate state; closed is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk parse, site, dest, mode, method, policy, state and settle."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "kind": None,
        "state": None,
    }
    if not isinstance(ctx, dict):
        return result
    try:
        fields = parse_metadata(text)
    except (ValueError, TypeError):
        return result
    state = ctx.get("state")
    event = ctx.get("event")
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "site"
    result["reason"] = "bad_site"
    try:
        site_rank(fields["site"])
    except ValueError:
        return result
    result["stage"] = "dest"
    result["reason"] = "bad_dest"
    try:
        kind = dest_kind(fields["dest"])
    except ValueError:
        return result
    result["stage"] = "mode"
    result["reason"] = "bad_mode"
    try:
        check_mode(fields["mode"])
    except ValueError:
        return result
    result["stage"] = "method"
    result["reason"] = "bad_method"
    try:
        check_method(fields["method"])
    except ValueError:
        return result
    result["stage"] = "policy"
    result["reason"] = "blocked"
    decision = isolation_policy(fields["site"], fields["dest"], fields["mode"], fields["method"])
    if decision == "block":
        return result
    result["stage"] = "state"
    result["reason"] = "bad_transition"
    try:
        settled = gate_state(state, event)
    except ValueError:
        return result
    result["kind"] = kind
    result["state"] = settled
    result["verdict"] = decision
    result["stage"] = "settle"
    result["reason"] = ""
    return result
