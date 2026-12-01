"""Public smoke tests for the BIKE decoder."""

from __future__ import annotations

import pytest

from bikekem import (
    SETS,
    bitflip_step,
    decode_ciphertext,
    decode_public_key,
    decode_trace,
    encapsulate,
    encode_public_key,
    encode_vector,
    open_kem_session,
    parameters,
    syndrome,
    weight,
)

SEED = bytes(range(32))
KEY_SET = "BIKE-128"
COLUMN = [0, 1, 3, 7, 15, 31, 63, 127]


def craft_key():
    table = parameters(KEY_SET)
    vector = encode_vector(COLUMN, KEY_SET)
    return encode_public_key(SEED, vector, KEY_SET), table


def error_vector(weight_wanted):
    return encode_vector([100 * (index + 1) for index in range(weight_wanted)], KEY_SET)


def test_parameter_tables_expose_the_budget() -> None:
    expected = {
        "BIKE-128": (1013, 10, 8, 5, 127, 143),
        "BIKE-192": (2039, 16, 10, 5, 255, 271),
        "BIKE-256": (4093, 20, 12, 5, 512, 528),
    }
    for name, (r, t, dv, max_iter, r_bytes, ct_len) in expected.items():
        table = parameters(name)
        assert (table["r"], table["t"], table["dv"]) == (r, t, dv)
        assert table["max_iter"] == max_iter
        assert table["r_bytes"] == r_bytes and table["h_bytes"] == r_bytes
        assert table["ct_len"] == ct_len
        assert table["threshold"] == (dv + 1) // 2
        assert table["spare_bits"] == r_bytes * 8 - r
    with pytest.raises(ValueError):
        parameters("BIKE-512")


def test_weight_ignores_the_padding_bits() -> None:
    table = parameters()
    packed = bytearray(table["r_bytes"])
    packed[-1] = 0xE0
    assert weight(bytes(packed), KEY_SET) == 0
    packed[-1] = 0x1F
    assert weight(bytes(packed), KEY_SET) == 5
    assert weight(encode_vector([0, 1, 2], KEY_SET), KEY_SET) == 3
    with pytest.raises(ValueError):
        encode_vector([table["r"]], KEY_SET)
    with pytest.raises(ValueError):
        weight(bytes(table["r_bytes"] - 1), KEY_SET)


def test_syndrome_and_one_flip_round_are_consistent() -> None:
    key, table = craft_key()
    error = error_vector(table["t"])
    assert weight(error, KEY_SET) == table["t"]
    check = syndrome(key, error)
    assert len(check) == table["r_bytes"]
    step = bitflip_step(key, check, bytes(table["r_bytes"]))
    assert step["flipped"] == tuple(100 * (index + 1) for index in range(table["t"]))
    assert step["error"] == error
    assert weight(step["syndrome"], KEY_SET) == 0


def test_decode_settles_on_the_encapsulated_error() -> None:
    key, table = craft_key()
    error = error_vector(table["t"])
    sealed = encapsulate(key, error)
    assert len(sealed["ciphertext"]) == table["ct_len"]
    trace = decode_trace(key, sealed["ciphertext"][: table["r_bytes"]])
    assert trace["converged"] is True
    assert trace["iterations"] == 1
    assert trace["error"] == error
    assert trace["weight"] == table["t"]
    result = open_kem_session(key, sealed["ciphertext"])
    assert result["state"] == "accepted"
    assert result["stage"] == "settle"
    assert result["shared_secret"] == sealed["shared_secret"]
    assert result["rounds"] == 1


def test_framing_and_policy_are_enforced() -> None:
    key, table = craft_key()
    sealed = encapsulate(key, error_vector(table["t"]))
    for bad in (sealed["ciphertext"] + b"\x00", sealed["ciphertext"][:-1]):
        with pytest.raises(ValueError):
            decode_ciphertext(bad)
        result = open_kem_session(key, bad)
        assert result["state"] == "rejected"
        assert result["shared_secret"] is None
    corrupted = bytearray(sealed["ciphertext"])
    corrupted[5] ^= 0x40
    loose = open_kem_session(key, bytes(corrupted))
    assert loose["state"] == "implicit_rejected"
    assert loose["implicit"] is True
    assert loose["shared_secret"] is not None
    strict = open_kem_session(key, bytes(corrupted), policy="reject")
    assert strict["state"] == "rejected"
    assert strict["implicit"] is False
    assert strict["shared_secret"] is None
    with pytest.raises(ValueError):
        open_kem_session(key, sealed["ciphertext"], policy="permissive")
    assert set(SETS) >= {"BIKE-128", "BIKE-192", "BIKE-256"}
    assert decode_public_key(key)["name"] == KEY_SET