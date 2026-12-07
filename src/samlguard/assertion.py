"""Assertion validation for a SAML service provider.

Ordered stages: provider parse, envelope structure, signature reference,
digest and signature value, assertion conditions, session issue.  The envelope
is modelled as a node tree so that the binding between the element that is
signed and the element that is consumed stays explicit.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid saml response"
STAGES = ("parse", "structure", "reference", "digest", "conditions", "session")
TAGS = ("Response", "Assertion", "Signature", "Advice")
CONDITION_KEYS = ("audience", "recipient", "in_response_to", "not_before", "not_on_or_after")
MAX_SKEW = 120
MAX_AGE_LOW = 60
MAX_AGE_HIGH = 3600
ID = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{7,63}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ENTITY = re.compile(r"^https://[a-z0-9][a-z0-9.-]*[a-z0-9](/[a-z0-9._~/-]*)?$")
NAME = re.compile(r"^[A-Za-z0-9@._-]{1,128}$")
SINDEX = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
ATTR = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
FORMATS = ("persistent", "email", "transient")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _canonical(node):
    parts = [node["tag"]]
    for name in sorted(node["attrs"]):
        parts.append("%s=%s" % (name, node["attrs"][name]))
    conditions = node.get("conditions")
    if conditions:
        for name in sorted(conditions):
            parts.append("%s=%s" % (name, conditions[name]))
    parts.append(node.get("text", ""))
    return "|".join(parts)


def _walk(node, parent=None):
    yield parent, node
    for child in node["children"]:
        for item in _walk(child, node["tag"]):
            yield item


def _node(value):
    node = _object(value, ("tag", "attrs", "children"), ("text", "conditions"))
    if not isinstance(node["tag"], str) or node["tag"] not in TAGS:
        _fail()
    if not isinstance(node["attrs"], dict):
        _fail()
    for name, item in node["attrs"].items():
        if not isinstance(name, str) or not name.isascii():
            _fail()
        if isinstance(item, bool):
            _fail()
        if isinstance(item, int):
            continue
        if not isinstance(item, str) or not item.isascii():
            _fail()
    for child in _items(node["children"], 0, 8):
        _node(child)
    text = node.get("text", "")
    if not isinstance(text, str) or not text.isascii():
        _fail()
    return node


def profile():
    """Report the vocabulary and numeric windows of the assertion check."""
    return {
        "stages": list(STAGES),
        "tags": list(TAGS),
        "skew": [0, MAX_SKEW],
        "max_age": [MAX_AGE_LOW, MAX_AGE_HIGH],
        "formats": list(FORMATS),
    }


def compile_sp(document):
    """Validate the service provider registration document."""
    if not isinstance(document, dict) or set(document) != {"sp"}:
        _fail()
    raw = _exact(
        document["sp"],
        ("entity_id", "acs_url", "idp_entity_id", "skew", "max_age", "require_signed"),
    )
    entity = _text(raw["entity_id"], 96)
    acs = _text(raw["acs_url"], 96)
    idp = _text(raw["idp_entity_id"], 96)
    for item in (entity, acs, idp):
        if ENTITY.match(item) is None:
            _fail()
    skew = _int(raw["skew"], 0, MAX_SKEW)
    age = _int(raw["max_age"], MAX_AGE_LOW, MAX_AGE_HIGH)
    if not isinstance(raw["require_signed"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "entity_id": entity,
        "acs_url": acs,
        "idp_entity_id": idp,
        "skew": skew,
        "max_age": age,
        "require_signed": raw["require_signed"],
        "key": hashlib.sha256(idp.encode("ascii")).digest(),
    }


def inspect_structure(parsed, document):
    """Require one response, one assertion, one signature and unique ids."""
    if parsed.get("state") != "parsed":
        return parsed
    root = _node(_object(document, ("root",))["root"])
    if root["tag"] != "Response":
        _fail()
    nodes = list(_walk(root))
    assertions = [(parent, node) for parent, node in nodes if node["tag"] == "Assertion"]
    signatures = [(parent, node) for parent, node in nodes if node["tag"] == "Signature"]
    if len(assertions) != 1:
        return _skip("structure", "assertions")
    if len(signatures) != 1:
        return _skip("structure", "signature")
    assertion_parent, assertion = assertions[0]
    # Clause 1: the assertion that is consumed must be a direct child of the
    # Response root, just like the signature.
    if assertion_parent != "Response":
        return _skip("structure", "assertions")
    identifiers = []
    for _, node in nodes:
        if "ID" in node["attrs"]:
            value = _text(node["attrs"]["ID"], 64, 8)
            if ID.match(value) is None:
                _fail()
            identifiers.append(value)
    if len(identifiers) != len(set(identifiers)):
        # Clause 1: an identifier carried by any node must be unique in the
        # whole document; a repeated id makes the document illegal.
        _fail()
    if "ID" not in assertion["attrs"]:
        _fail()
    conditions = _exact(assertion.get("conditions"), CONDITION_KEYS)
    for name in ("audience", "recipient", "in_response_to"):
        _text(conditions[name], 96)
    for name in ("not_before", "not_on_or_after"):
        _int(conditions[name], 0, 2 ** 31)
    state = dict(parsed)
    state.update(
        {
            "state": "structured",
            "stage": "structure",
            "stages": list(STAGES[:2]),
            "assertion": assertion,
            "assertion_parent": assertion_parent,
            "signature": signatures[0][1],
            "signature_parent": signatures[0][0],
            "identifiers": identifiers,
        }
    )
    return state


def check_reference(structured):
    """Bind the signature reference and its placement to the consumed element."""
    if structured.get("state") != "structured":
        return structured
    signature = _exact(structured["signature"]["attrs"], ("Reference", "DigestValue", "SignatureValue"))
    reference = _text(signature["Reference"], 72, 2)
    digest = _text(signature["DigestValue"], 64, 64)
    value = _text(signature["SignatureValue"], 64, 64)
    if HEX64.match(digest) is None or HEX64.match(value) is None:
        _fail()
    # Clause 2: the reference must be exactly "#" plus the identifier of the
    # assertion that is subsequently consumed -- never the response id or any
    # other node's id, and never a merely contained/prefixed match.
    consumed_id = structured["assertion"]["attrs"]["ID"]
    if reference != "#" + consumed_id:
        return _skip("reference", "reference")
    # Clause 1/2: the signature must be a direct child of the Response root;
    # a signature hung inside the assertion is a wrapping placement.
    if structured["signature_parent"] != "Response":
        return _skip("reference", "placement")
    state = dict(structured)
    state.update(
        {
            "state": "referenced",
            "stage": "reference",
            "stages": list(STAGES[:3]),
            "reference": reference,
            "declared_digest": digest,
            "signature_value": value,
        }
    )
    return state


def verify_digest(referenced):
    """Recompute the canonical digest and the provider signature value."""
    if referenced.get("state") != "referenced":
        return referenced
    canonical = _canonical(referenced["assertion"])
    digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    # Clause 3: the recomputed digest must equal the declared value in full;
    # equal length (or a shared prefix) is not equality.
    if not hmac.compare_digest(referenced["declared_digest"], digest):
        return _skip("digest", "digest")
    expect = hmac.new(
        referenced["key"], referenced["reference"].encode("ascii"), hashlib.sha256
    ).hexdigest()
    # Clause 4: the MAC covers the complete signature value; comparing only
    # a prefix would let a truncated/forged tail through.
    if not hmac.compare_digest(expect, referenced["signature_value"]):
        return _skip("digest", "signature")
    state = dict(referenced)
    state.update(
        {
            "state": "verified",
            "stage": "digest",
            "stages": list(STAGES[:4]),
            "digest": digest,
        }
    )
    return state


def check_conditions(verified, request, now):
    """Check audience, recipient, correlation and the assertion lifetime."""
    if verified.get("state") != "verified":
        return verified
    req = _exact(request, ("id", "acs_url"))
    request_id = _text(req["id"], 64, 8)
    if req["acs_url"] != verified["acs_url"]:
        return _skip("conditions", "recipient")
    conditions = verified["assertion"]["conditions"]
    # Clause 5: audience and recipient must equal the registered values
    # character for character; substring or prefix matches are not accepted.
    if conditions["audience"] != verified["entity_id"]:
        return _skip("conditions", "audience")
    if conditions["recipient"] != verified["acs_url"]:
        return _skip("conditions", "recipient")
    if conditions["in_response_to"] != request_id:
        return _skip("conditions", "correlation")
    stamp = _int(now, 0, 2 ** 31)
    # Clause 6, lifetime windows evaluated with the registered skew:
    # now >= not_on_or_after + skew          -> expired (boundary inclusive)
    # now + skew < not_before                -> not yet valid
    if stamp >= conditions["not_on_or_after"] + verified["skew"]:
        return _skip("conditions", "expired")
    if stamp + verified["skew"] < conditions["not_before"]:
        return _skip("conditions", "not_yet")
    issued = _int(verified["assertion"]["attrs"].get("IssueInstant"), 0, 2 ** 31)
    # IssueInstant earlier than now - max_age - skew is stale.
    if issued < stamp - verified["max_age"] - verified["skew"]:
        return _skip("conditions", "stale")
    state = dict(verified)
    state.update(
        {
            "state": "conditioned",
            "stage": "conditions",
            "stages": list(STAGES[:5]),
            "stamp": stamp,
            "request_id": request_id,
        }
    )
    return state


def issue_session(conditioned, session, used):
    """Create the local session only for an allowlisted subject and format."""
    if conditioned.get("state") != "conditioned":
        return conditioned
    sess = _exact(session, ("name_id", "format", "session_index", "attributes"))
    name = _text(sess["name_id"], 128)
    if NAME.match(name) is None:
        _fail()
    if sess["format"] not in FORMATS:
        _fail()
    index = _text(sess["session_index"], 64, 16)
    if SINDEX.match(index) is None:
        _fail()
    history = []
    for item in _items(used, 0, 64):
        history.append(_text(item, 64, 16))
    if index in history:
        return _skip("session", "replay")
    attributes = sess["attributes"]
    if not isinstance(attributes, dict) or len(attributes) > 8:
        _fail()
    for key, values in attributes.items():
        if not isinstance(key, str) or ATTR.match(key) is None:
            _fail()
        for value in _items(values, 1, 5):
            _text(value, 64)
    material = "{}:{}:{}".format(conditioned["entity_id"], name, index)
    return {
        "state": "issued",
        "stage": "session",
        "stages": list(STAGES),
        "allowed": True,
        "session_id": "sid_" + hashlib.sha256(material.encode("ascii")).hexdigest()[:24],
        "name_id": name,
        "format": sess["format"],
        "session_index": index,
        "attributes": sorted(attributes),
        "expires_at": conditioned["stamp"] + conditioned["max_age"],
    }


def run_sso(document, response, request, session, used, now):
    """Drive parse, structure, reference, digest, conditions and session."""
    try:
        parsed = compile_sp(document)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_sp")
    try:
        structured = inspect_structure(parsed, response)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("structure", "malformed_response")
    if structured["state"] != "structured":
        return structured
    try:
        referenced = check_reference(structured)
    except (ValueError, TypeError, KeyError):
        return _rejected("reference", "malformed_signature")
    if referenced["state"] != "referenced":
        return referenced
    try:
        verified = verify_digest(referenced)
    except (ValueError, TypeError):
        return _rejected("digest", "malformed_digest")
    if verified["state"] != "verified":
        return verified
    try:
        conditioned = check_conditions(verified, request, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("conditions", "malformed_conditions")
    if conditioned["state"] != "conditioned":
        return conditioned
    try:
        return issue_session(conditioned, session, used)
    except (ValueError, TypeError, KeyError):
        return _rejected("session", "malformed_session")