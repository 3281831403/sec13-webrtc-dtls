"""Public checks for the WebRTC DTLS handshake walk."""

from __future__ import annotations

import hashlib

import pytest

from dtlshandshake import (
    STAGES,
    export_keys,
    fingerprint_of,
    negotiate,
    normalize_fingerprint,
    parse_transcript,
    profile,
    run_handshake,
    verify_identity,
)

DER = "3082010a020301000102"
RANDOM = "11" * 32
FINGER = hashlib.sha256(bytes.fromhex(DER)).hexdigest()
GCM = "srtp_aead_aes128_gcm"
CM = "srtp_aes128_cm_hmac_sha1"
LABEL = "EXTRACTOR-dtls_srtp"


def transcript(offered=(GCM, CM), chosen=CM, version="fefd", server_version=None, der=DER):
    return {
        "messages": [
            {"type": "client_hello", "version": version, "random": RANDOM, "suites": list(offered)},
            {"type": "server_hello", "version": version if server_version is None else server_version,
             "random": "22" * 32, "suite": chosen},
            {"type": "certificate", "der": der},
            {"type": "server_key_exchange", "params": "aabb"},
            {"type": "finished", "verify": "33" * 32},
        ]
    }


def canonical(messages):
    lines = []
    for message in messages:
        parts = []
        for key in sorted(message):
            if key == "type":
                continue
            value = message[key]
            if isinstance(value, list):
                value = "|".join(value)
            parts.append("%s=%s" % (key, value))
        lines.append(",".join(parts))
    return lines


def digest_of(messages):
    return hashlib.sha256("\n".join(canonical(messages)).encode("ascii")).hexdigest()


def test_terminal_profile_and_transcript_digest():
    front = profile()
    assert front["versions"] == ["fefd", "fefc"]
    assert front["profiles"]["srtp_aead_aes128_gcm"] == [16, 12]
    assert front["profiles"][CM] == [16, 14]
    assert front["stages"] == list(STAGES) and front["max_suites"] == 8

    doc = transcript()
    parsed = parse_transcript(doc)
    assert parsed["state"] == "parsed" and parsed["stages"] == ["transcript"]
    assert parsed["version"] == "fefd"
    assert parsed["offered"] == [GCM, CM] and parsed["chosen"] == CM
    assert parsed["der"] == DER
    assert parsed["digest"] == digest_of(doc["messages"])

    messages = doc["messages"]
    short_random = [dict(message) for message in messages]
    short_random[0]["random"] = "abcd"
    for broken in (
        {"messages": messages[:-1]},
        {"messages": list(reversed(messages))},
        {"messages": short_random},
        {"messages": messages, "role": "client"},
    ):
        with pytest.raises(ValueError):
            parse_transcript(broken)
    with pytest.raises(ValueError):
        profile("srtp_null")


def test_chosen_suite_decides_the_profile():
    agreed = negotiate(parse_transcript(transcript(offered=(GCM, CM), chosen=CM)))
    assert agreed["state"] == "negotiated" and agreed["stages"] == list(STAGES[:2])
    assert agreed["suite"] == CM and (agreed["key_len"], agreed["salt_len"]) == (16, 14)

    other = negotiate(parse_transcript(transcript(offered=(CM, GCM), chosen=GCM)))
    assert (other["key_len"], other["salt_len"]) == (16, 12)

    with pytest.raises(ValueError):
        negotiate(parse_transcript(transcript(offered=(CM,), chosen=GCM)))
    with pytest.raises(ValueError):
        negotiate({})


def test_fingerprint_helpers():
    assert fingerprint_of(DER) == hashlib.sha256(bytes.fromhex(DER)).hexdigest()
    assert len(fingerprint_of(DER)) == 64
    assert normalize_fingerprint(FINGER.upper()) == FINGER
    assert normalize_fingerprint(":".join(FINGER[i:i + 2] for i in range(0, 64, 2))) == FINGER
    for bad in ("aabb", FINGER[:-2], FINGER + "00", "z" * 64, ""):
        with pytest.raises(ValueError):
            normalize_fingerprint(bad)
    with pytest.raises(ValueError):
        fingerprint_of("zz")
    with pytest.raises(ValueError):
        fingerprint_of("abc")


def test_identity_comparison_is_exact():
    agreed = negotiate(parse_transcript(transcript()))
    verified = verify_identity(agreed, FINGER)
    assert verified["state"] == "verified" and verified["stages"] == list(STAGES[:3])
    assert verified["fingerprint"] == FINGER
    assert verified["suite"] == CM

    flipped = FINGER[:-2] + ("11" if FINGER[-2:] != "11" else "22")
    with pytest.raises(ValueError):
        verify_identity(agreed, flipped)
    with pytest.raises(ValueError):
        verify_identity(agreed, "00" * 32)
    with pytest.raises(ValueError):
        verify_identity(parse_transcript(transcript()), FINGER)


def test_key_export_and_full_walk():
    verified = verify_identity(negotiate(parse_transcript(transcript())), FINGER)
    keys = export_keys(verified)
    seed = bytes.fromhex(verified["digest"])
    for side in ("client", "server"):
        want = hashlib.sha256(LABEL.encode("ascii") + b"|" + seed + b"|" + side.encode("ascii")).hexdigest()
        assert keys[side] == want
    assert keys["client"] != keys["server"]
    assert keys["label"] == LABEL and keys["length"] == 32

    relabelled = export_keys(verified, "webrtc-export-2")
    assert relabelled["client"] != keys["client"] and relabelled["server"] != keys["server"]
    assert export_keys(verified, LABEL, 16)["client"] == keys["client"][:32]
    for bad_label in ("x" * 33, "", "bad label", "slash/inside"):
        with pytest.raises(ValueError):
            export_keys(verified, bad_label)
    with pytest.raises(ValueError):
        export_keys(verified, LABEL, 8)
    with pytest.raises(ValueError):
        export_keys(negotiate(parse_transcript(transcript())), LABEL)

    report = run_handshake(transcript(), FINGER)
    assert report["state"] == "established" and report["stages"] == list(STAGES)
    assert report["suite"] == CM and report["profile"] == [16, 14]
    assert report["fingerprint"] == FINGER and report["digest"] == parsed_digest()
    assert report["keys"] == keys
    assert run_handshake(transcript(), FINGER) == report

    refused = run_handshake(transcript(), "00" * 32)
    assert refused["state"] == "rejected" and refused["stage"] == "identity"
    assert refused["stages"] == list(STAGES[:2])
    assert refused["suite"] == "" and refused["digest"] == "" and refused["keys"] == {}


def parsed_digest():
    return parse_transcript(transcript())["digest"]