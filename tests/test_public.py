"""Public acceptance tests for SAML assertion binding."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from samlguard import (
    STAGES,
    check_conditions,
    check_reference,
    compile_sp,
    inspect_structure,
    issue_session,
    profile,
    run_sso,
    verify_digest,
)

IDP = "https://idp.example"
SP = "https://sp.example"
ACS = "https://sp.example/acs"
AID = "assertion-1"
RID = "request-1"


def sp(**over):
    raw = {
        "entity_id": SP,
        "acs_url": ACS,
        "idp_entity_id": IDP,
        "skew": 5,
        "max_age": 300,
        "require_signed": True,
    }
    raw.update(over)
    return {"sp": raw}


def key():
    return hashlib.sha256(IDP.encode("ascii")).digest()


def canonical(node):
    parts = [node["tag"]]
    for name in sorted(node["attrs"]):
        parts.append("%s=%s" % (name, node["attrs"][name]))
    for name in sorted(node["conditions"]):
        parts.append("%s=%s" % (name, node["conditions"][name]))
    parts.append(node.get("text", ""))
    return "|".join(parts)


def assertion(**over):
    conds = {"audience": SP, "recipient": ACS, "in_response_to": RID, "not_before": 900, "not_on_or_after": 1200}
    node = {
        "tag": "Assertion",
        "attrs": {"ID": AID, "IssueInstant": 950},
        "children": [],
        "conditions": conds,
        "text": "subject=alice",
    }
    for name, value in over.items():
        if name in conds:
            conds[name] = value
        elif name == "text":
            node["text"] = value
        elif name in ("ID", "IssueInstant"):
            node["attrs"][name] = value
        else:
            node["attrs"][name] = value
    return node


def sign(node, reference=None):
    digest = hashlib.sha256(canonical(node).encode("ascii")).hexdigest()
    ref = reference if reference is not None else "#" + node["attrs"]["ID"]
    value = hmac.new(key(), ref.encode("ascii"), hashlib.sha256).hexdigest()
    return {"tag": "Signature", "attrs": {"Reference": ref, "DigestValue": digest, "SignatureValue": value}, "children": []}


def response(*children):
    return {"root": {"tag": "Response", "attrs": {"ID": "response-1"}, "children": list(children)}}


def valid(**over):
    node = assertion(**over)
    return response(node, sign(node))


def tampered(text="subject=bob"):
    node = assertion()
    sig = sign(node)
    node["text"] = text
    return response(node, sig)


def parsed(**over):
    return compile_sp(sp(**over))


def structured(doc=None):
    return inspect_structure(parsed(), doc if doc is not None else valid())


def verified(**over):
    return verify_digest(check_reference(structured(valid(**over))))


def test_provider_document_windows_are_enforced():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["skew"] == [0, 120]
    assert compile_sp(sp(skew=120))["skew"] == 120
    with pytest.raises(ValueError):
        compile_sp(sp(skew=121))
    with pytest.raises(ValueError):
        compile_sp(sp(entity_id=SP.upper()))
    with pytest.raises(ValueError):
        compile_sp(sp(acs_url="http://sp.example/acs"))


def test_structure_allows_one_assertion_and_unique_ids():
    assert structured()["state"] == "structured"
    assert structured()["identifiers"] == ["response-1", AID]

    node = assertion()
    two = response(node, assertion(ID="assertion-2"), sign(node))
    state = inspect_structure(parsed(), two)
    assert state["state"] == "skipped" and state["reason"] == "assertions"

    echo = {"tag": "Advice", "attrs": {"ID": AID}, "children": []}
    with pytest.raises(ValueError):
        inspect_structure(parsed(), response(node, echo, sign(node)))


def test_reference_must_name_the_consumed_element():
    node = assertion()
    elsewhere = check_reference(structured(response(node, sign(node, reference="#response-1"))))
    assert elsewhere["state"] == "skipped" and elsewhere["reason"] == "reference"

    nested = dict(node)
    nested["children"] = [sign(node)]
    placed = check_reference(structured(response(nested)))
    assert placed["state"] == "skipped" and placed["reason"] == "placement"


def test_digest_and_signature_value_are_compared_in_full():
    good = verified()
    assert good["state"] == "verified" and good["stages"] == ["parse", "structure", "reference", "digest"]

    body = check_reference(structured(tampered()))
    assert verify_digest(body)["reason"] == "digest"

    node = assertion()
    sig = sign(node)
    sig["attrs"]["SignatureValue"] = sig["attrs"]["SignatureValue"][:-1] + "0"
    clipped = verify_digest(check_reference(structured(response(node, sig))))
    assert clipped["state"] == "skipped" and clipped["reason"] == "signature"


def test_conditions_compare_exactly_and_close_the_window():
    assert check_conditions(verified(), {"id": RID, "acs_url": ACS}, 1000)["state"] == "conditioned"

    wide = verified(audience=SP + ".evil")
    assert check_conditions(wide, {"id": RID, "acs_url": ACS}, 1000)["reason"] == "audience"

    deep = verified(recipient=ACS + "/extra")
    assert check_conditions(deep, {"id": RID, "acs_url": ACS}, 1000)["reason"] == "recipient"

    edge = verified(not_on_or_after=995)
    assert check_conditions(edge, {"id": RID, "acs_url": ACS}, 1000)["reason"] == "expired"

    done = run_sso(sp(), valid(), {"id": RID, "acs_url": ACS}, {"name_id": "alice@example", "format": "email", "session_index": "s" * 20, "attributes": {"role": ["admin"]}}, [], 1000)
    assert done["state"] == "issued" and done["stages"] == list(STAGES)
    assert issue_session(check_conditions(verified(), {"id": RID, "acs_url": ACS}, 1000), {"name_id": "alice@example", "format": "email", "session_index": "s" * 20, "attributes": {}}, ["s" * 20])["reason"] == "replay"