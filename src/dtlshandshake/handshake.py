"""WebRTC DTLS handshake: transcript, suite choice, identity, key export.

A transcript is one document with one messages list that must hold exactly the
five flights in order: client hello, server hello, certificate, server key
exchange and finished.  Both hellos carry a version from the two supported
ones and both must agree, random fields are thirty two bytes of lower case hex,
and the finished verify field is the same size.  The client offers between one
and eight suites without repeats; the server hello names one of them and that
name decides the SRTP profile, so the key and salt lengths come from the chosen
suite and not from the first suite on offer.  Identity is the SHA-256 of the
certificate bytes, written as sixty four lower case hex characters, compared
against the expected value with a full equality test.  The exporter mixes the
label, the transcript digest and the direction, so the two directions never
share material and a new label always yields new keys.  The walk is transcript,
negotiate, identity, export and report, and a refusal hands back no suite, no
digest and no keys at all.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid dtls handshake"
STAGES = ("transcript", "negotiate", "identity", "export", "report")
VERSIONS = ("fefd", "fefc")
SUITES = ("srtp_aead_aes128_gcm", "srtp_aes128_cm_hmac_sha1")
PROFILES = {"srtp_aead_aes128_gcm": (16, 12), "srtp_aes128_cm_hmac_sha1": (16, 14)}
ORDER = ("client_hello", "server_hello", "certificate", "server_key_exchange", "finished")
MAX_DER = 4096
MAX_SUITES = 8
DEFAULT_LABEL = "EXTRACTOR-dtls_srtp"
MAX_LABEL = 32
LABEL_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
HEX_CHARS = "0123456789abcdef"


def _text(value, low, high):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    if not low <= len(value) <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, low, high):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    if not low <= len(value) <= high or len(value) % 2 != 0:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def _frames(message):
    parts = []
    for key in sorted(message):
        if key == "type":
            continue
        value = message[key]
        if isinstance(value, list):
            value = "|".join(value)
        parts.append("%s=%s" % (key, value))
    return ",".join(parts)


def profile(suite=SUITES[0]):
    """Report the versions, the suites and the profile each suite implies."""
    if suite not in SUITES:
        raise ValueError(ERROR)
    key_len, salt_len = PROFILES[suite]
    return {
        "suite": suite,
        "versions": list(VERSIONS),
        "suites": list(SUITES),
        "profiles": {name: list(shape) for name, shape in PROFILES.items()},
        "key_len": key_len,
        "salt_len": salt_len,
        "stages": list(STAGES),
        "max_suites": MAX_SUITES,
    }


def parse_transcript(document):
    """Check the five flights, their order, their versions and their hex sizes."""
    if not isinstance(document, dict) or set(document) != {"messages"}:
        raise ValueError(ERROR)
    messages = document["messages"]
    if not isinstance(messages, list) or len(messages) != len(ORDER):
        raise ValueError(ERROR)
    for index, message in enumerate(messages):
        if not isinstance(message, dict) or message.get("type") != ORDER[index]:
            raise ValueError(ERROR)
    client, server, certificate, exchange, finished = messages
    if set(client) != {"type", "version", "random", "suites"}:
        raise ValueError(ERROR)
    if set(server) != {"type", "version", "random", "suite"}:
        raise ValueError(ERROR)
    if set(certificate) != {"type", "der"}:
        raise ValueError(ERROR)
    if set(exchange) != {"type", "params"}:
        raise ValueError(ERROR)
    if set(finished) != {"type", "verify"}:
        raise ValueError(ERROR)

    if client["version"] not in VERSIONS or server["version"] not in VERSIONS:
        raise ValueError(ERROR)
    if client["version"] != server["version"]:
        raise ValueError(ERROR)

    for message in (client, server):
        _hex(message["random"], 64, 64)
    _hex(certificate["der"], 4, MAX_DER)
    _hex(exchange["params"], 2, MAX_DER)
    _hex(finished["verify"], 64, 64)

    offered = client["suites"]
    if not isinstance(offered, list) or not 1 <= len(offered) <= MAX_SUITES:
        raise ValueError(ERROR)
    for suite in offered:
        if suite not in SUITES or offered.count(suite) != 1:
            raise ValueError(ERROR)
    chosen = server["suite"]
    if chosen not in SUITES:
        raise ValueError(ERROR)

    frames = [_frames(message) for message in messages]
    digest = hashlib.sha256("\n".join(frames).encode("ascii")).hexdigest()
    return {
        "state": "parsed",
        "stage": "transcript",
        "stages": list(STAGES[:1]),
        "version": client["version"],
        "offered": list(offered),
        "chosen": chosen,
        "der": certificate["der"],
        "digest": digest,
        "frames": frames,
    }


def negotiate(state):
    """Take the suite the server named and read the profile it implies."""
    if not isinstance(state, dict) or state.get("state") != "parsed":
        raise ValueError(ERROR)
    chosen = state.get("chosen")
    offered = state.get("offered")
    if not isinstance(offered, list) or chosen not in offered:
        raise ValueError(ERROR)
    if chosen not in PROFILES:
        raise ValueError(ERROR)
    key_len, salt_len = PROFILES[chosen]
    out = dict(state)
    out.update(
        state="negotiated",
        stage="negotiate",
        stages=list(STAGES[:2]),
        suite=chosen,
        key_len=key_len,
        salt_len=salt_len,
    )
    return out


def fingerprint_of(der_hex):
    """Derive the sixty four character identity of the certificate bytes."""
    text = _hex(der_hex, 4, MAX_DER)
    return hashlib.sha256(bytes.fromhex(text)).hexdigest()


def normalize_fingerprint(text):
    """Drop the separators of an identity and demand thirty two bytes."""
    if not isinstance(text, str) or not text:
        raise ValueError(ERROR)
    plain = text.replace(":", "")
    if len(plain) != 64:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in plain.lower()):
        raise ValueError(ERROR)
    return plain.lower()


def verify_identity(state, expected):
    """Compare the certificate identity with the one the signalling carried."""
    if not isinstance(state, dict) or state.get("state") != "negotiated":
        raise ValueError(ERROR)
    wanted = normalize_fingerprint(expected)
    actual = fingerprint_of(state.get("der"))
    if actual != wanted:
        raise ValueError(ERROR)
    out = dict(state)
    out.update(state="verified", stage="identity", stages=list(STAGES[:3]), fingerprint=actual)
    return out


def export_keys(state, label=DEFAULT_LABEL, length=32):
    """Mix label, transcript and direction into the two directional keys."""
    if not isinstance(state, dict) or state.get("state") != "verified":
        raise ValueError(ERROR)
    if not isinstance(label, str) or not 1 <= len(label) <= MAX_LABEL:
        raise ValueError(ERROR)
    if any(char not in LABEL_CHARS for char in label):
        raise ValueError(ERROR)
    if not isinstance(length, int) or isinstance(length, bool) or not 16 <= length <= 32:
        raise ValueError(ERROR)
    digest = state.get("digest")
    if not isinstance(digest, str) or len(digest) != 64:
        raise ValueError(ERROR)
    seed = bytes.fromhex(digest)
    keys = {}
    for side in ("client", "server"):
        material = hashlib.sha256(
            label.encode("ascii") + b"|" + seed + b"|" + side.encode("ascii")
        ).hexdigest()
        keys[side] = material[: 2 * length]
    keys["label"] = label
    keys["length"] = length
    return keys


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "suite": "",
        "profile": [],
        "fingerprint": "",
        "digest": "",
        "keys": {},
    }


def run_handshake(document, expected, label=DEFAULT_LABEL, length=32):
    """Walk transcript, negotiate, identity, export and report."""
    try:
        parsed = parse_transcript(document)
    except ValueError:
        return _reject("transcript", "malformed_transcript")
    try:
        agreed = negotiate(parsed)
    except ValueError:
        return _reject("negotiate", "suite_refused")
    try:
        verified = verify_identity(agreed, expected)
    except ValueError:
        return _reject("identity", "identity_mismatch")
    try:
        keys = export_keys(verified, label, length)
    except ValueError:
        return _reject("export", "export_refused")
    return {
        "state": "established",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "suite": verified["suite"],
        "profile": [verified["key_len"], verified["salt_len"]],
        "fingerprint": verified["fingerprint"],
        "digest": verified["digest"],
        "keys": keys,
    }