"""Public smoke tests for the PSK mixing key schedule."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from hpkemix import (
    AEAD_ID,
    EXPORT_LEN,
    EXPORT_MAX,
    G,
    KDF_ID,
    KEM_ID,
    KEY_LEN,
    MODE_BASE,
    MODE_PSK,
    NONCE_LEN,
    P,
    Q,
    STAGES,
    TAG,
    decap,
    derive_key_pair,
    encap,
    export,
    key_schedule,
    labeled_expand,
    labeled_extract,
    new_store,
    open_session,
    parameters,
    suite_id,
)

SUITE = b"HPKE" + KEM_ID.to_bytes(2, "big") + KDF_ID.to_bytes(2, "big") + AEAD_ID.to_bytes(2, "big")
RECIPIENT = derive_key_pair(b"recipient")
ENVELOPE = encap(RECIPIENT["pk"], b"ephemeral")


def u16(value):
    return value.to_bytes(2, "big")


def spec_extract(salt, label, ikm, suite=SUITE):
    body = TAG + suite + u16(len(label)) + label + u16(len(ikm)) + ikm
    return hmac.new(bytes(salt), body, hashlib.sha256).digest()


def spec_expand(prk, label, info, length, suite=SUITE):
    body = u16(length) + TAG + suite + u16(len(label)) + label + u16(len(info)) + info
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(bytes(prk), block + body + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def spec_schedule(mode, shared, info, psk=b"", psk_id=b""):
    eae = spec_extract(b"", b"eae_prk", u16(shared))
    context = bytes([mode]) + spec_extract(b"", b"psk_id_hash", psk_id) + spec_extract(b"", b"info_hash", info)
    secret = spec_extract(eae, b"secret", psk)
    return {
        "key": spec_expand(secret, b"key", context, KEY_LEN),
        "nonce": spec_expand(secret, b"base_nonce", context, NONCE_LEN),
        "exporter_secret": spec_expand(secret, b"export", context, EXPORT_LEN),
    }


def test_suite_and_labels() -> None:
    assert parameters()["stages"] == list(STAGES)
    assert parameters()["modes"] == {"base": 0, "psk": 1}
    assert parameters()["key_len"] == KEY_LEN == 16
    assert parameters()["nonce_len"] == NONCE_LEN == 12
    assert parameters()["export_max"] == EXPORT_MAX == 64
    assert suite_id() == SUITE
    assert suite_id(KEM_ID, 0x0002) == b"HPKE" + u16(KEM_ID) + b"\x00\x02" + u16(AEAD_ID)
    assert labeled_extract(SUITE, b"salt", b"lab", b"ikm") == spec_extract(b"salt", b"lab", b"ikm")
    prk = spec_extract(b"", b"lab", b"ikm")
    assert labeled_expand(SUITE, prk, b"lab", b"info", 16) == spec_expand(prk, b"lab", b"info", 16)
    with pytest.raises(ValueError):
        labeled_expand(SUITE, prk, b"lab", b"info", 0)


def test_group_and_kem() -> None:
    assert (P, G, Q) == (1019, 3, 509)
    assert pow(int.from_bytes(RECIPIENT["pk"], "big"), Q, P) == 1
    assert decap(RECIPIENT["sk"], ENVELOPE["enc"]) == ENVELOPE["shared"]
    with pytest.raises(ValueError):
        encap(b"\x00\x02", b"seed")
    with pytest.raises(ValueError):
        decap(RECIPIENT["sk"], b"\x00\x01")
    other = encap(RECIPIENT["pk"], b"other")
    assert other["shared"] != ENVELOPE["shared"]
    assert key_schedule(MODE_BASE, other["shared"], b"info")["key"] == spec_schedule(
        MODE_BASE, other["shared"], b"info"
    )["key"]


def test_base_schedule() -> None:
    shared = ENVELOPE["shared"]
    session = key_schedule(MODE_BASE, shared, b"info")
    expected = spec_schedule(MODE_BASE, shared, b"info")
    assert session["key"] == expected["key"]
    assert session["nonce"] == expected["nonce"]
    assert len(session["key"]) == KEY_LEN
    assert len(session["nonce"]) == NONCE_LEN
    with pytest.raises(ValueError):
        key_schedule(2, shared, b"info")
    with pytest.raises(ValueError):
        key_schedule(MODE_BASE, 0, b"info")


def test_psk_schedule() -> None:
    shared = ENVELOPE["shared"]
    base = key_schedule(MODE_BASE, shared, b"info")
    mixed = key_schedule(MODE_PSK, shared, b"info", b"psk", b"id-one")
    expected = spec_schedule(MODE_PSK, shared, b"info", b"psk", b"id-one")
    assert mixed["key"] == expected["key"]
    assert mixed["exporter_secret"] == expected["exporter_secret"]
    assert mixed["key"] != base["key"]
    assert key_schedule(MODE_PSK, shared, b"info", b"psk", b"id-two")["key"] != mixed["key"]
    assert key_schedule(MODE_PSK, shared, b"info", b"other", b"id-one")["key"] != mixed["key"]
    blank = key_schedule(MODE_PSK, shared, b"info", b"psk", b"")
    assert blank["key"] != base["key"]
    assert blank["key"] != mixed["key"]


def test_session_export() -> None:
    store = new_store()
    verdict = open_session(store, RECIPIENT["sk"], ENVELOPE["enc"], b"info", b"ctx", 16)
    assert verdict["state"] == "accepted" and verdict["stage"] == "verdict"
    assert verdict["stages"] == list(STAGES)
    assert verdict["exported"] == spec_expand(verdict["exporter_secret"], b"export", b"ctx", 16)
    assert len(verdict["exported"]) == 16
    assert export({"suite": SUITE, "exporter_secret": verdict["exporter_secret"]}, b"ctx", 16) == verdict["exported"]
    other = open_session(new_store(), RECIPIENT["sk"], ENVELOPE["enc"], b"info", b"other", 16)
    assert other["exported"] != verdict["exported"]
    assert store["count"] == 1 and len(store["exports"]) == 1