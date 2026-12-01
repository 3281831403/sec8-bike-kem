"""BIKE bit flipping decoder with an iteration budget.

A public key is a packed r bit vector h with column weight dv.  A ciphertext is
a packed syndrome followed by a sixteen byte salt.  Decoding starts from the
all zero error and, for at most max_iter rounds, counts for every position how
many unsatisfied checks it touches and flips exactly those positions whose
count is strictly above the threshold (dv + 1) / 2.  A round that brings the
syndrome to zero ends decoding.  Whatever the decoder settles on must weigh t,
otherwise the session falls back to implicit rejection.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid bike object"
DEFAULT_SET = "BIKE-128"

SETS = {
    "BIKE-128": {"r": 1013, "t": 10, "dv": 8, "max_iter": 5},
    "BIKE-192": {"r": 2039, "t": 16, "dv": 10, "max_iter": 5},
    "BIKE-256": {"r": 4093, "t": 20, "dv": 12, "max_iter": 5},
}
SALT_LEN = 16
SEED_LEN = 32


def _xof(label, data, size):
    return hashlib.shake_128(label + b"|" + data).digest(size)


def _h(data):
    return hashlib.sha3_256(data).digest()


def _r_bytes(r):
    return (r + 7) // 8


def _mask(r):
    return (1 << r) - 1


def _canonical(packed, r):
    """Padding bits beyond r in the last packed byte must all be zero."""
    spare = len(packed) * 8 - r
    if spare and (packed[-1] >> (8 - spare)):
        return False
    return True


def _rot(value, shift, r):
    return ((int(value) << shift) | (int(value) >> (r - shift))) & _mask(r)


def parameters(name=DEFAULT_SET):
    """Return the parameter set together with the derived object sizes."""
    if name not in SETS:
        raise ValueError(ERROR)
    entry = SETS[name]
    r = entry["r"]
    packed = _r_bytes(r)
    return {
        "name": name,
        "r": r,
        "t": entry["t"],
        "dv": entry["dv"],
        "max_iter": entry["max_iter"],
        "threshold": (entry["dv"] + 1) // 2,
        "r_bytes": packed,
        "h_bytes": packed,
        "ct_len": packed + SALT_LEN,
        "spare_bits": packed * 8 - r,
    }


def encode_vector(positions, name=DEFAULT_SET):
    """Pack a set of bit positions into an r bit vector."""
    table = parameters(name)
    r = table["r"]
    value = 0
    for position in positions:
        index = int(position)
        if not 0 <= index < r:
            raise ValueError(ERROR)
        value |= 1 << index
    return value.to_bytes(table["r_bytes"], "little")


def weight(vector, name=DEFAULT_SET):
    """Number of set bits in an r bit vector, ignoring the padding bits."""
    table = parameters(name)
    raw = bytes(vector)
    if len(raw) != table["r_bytes"]:
        raise ValueError(ERROR)
    spare = table["spare_bits"]
    total = 0
    for index, byte in enumerate(raw):
        if index == len(raw) - 1 and spare:
            byte &= (1 << (8 - spare)) - 1
        total += bin(byte).count("1")
    return total


def decode_public_key(pk):
    """Split a public key into its seed and its packed h vector."""
    data = bytes(pk)
    for name in SETS:
        table = parameters(name)
        if len(data) == SEED_LEN + table["h_bytes"]:
            vector = data[SEED_LEN:]
            if not _canonical(vector, table["r"]):
                raise ValueError(ERROR)
            return {
                "name": name,
                "r": table["r"],
                "seed": data[:SEED_LEN],
                "h": vector,
            }
    raise ValueError(ERROR)


def encode_public_key(seed, vector, name=DEFAULT_SET):
    table = parameters(name)
    seed_bytes = bytes(seed)
    if len(seed_bytes) != SEED_LEN or len(bytes(vector)) != table["h_bytes"]:
        raise ValueError(ERROR)
    return seed_bytes + bytes(vector)


def syndrome(public_key, error):
    """The cyclic product h * error over GF(2), packed."""
    decoded = decode_public_key(public_key)
    name = decoded["name"]
    table = parameters(name)
    if len(bytes(error)) != table["r_bytes"]:
        raise ValueError(ERROR)
    h = int.from_bytes(decoded["h"], "little") & _mask(table["r"])
    e = int.from_bytes(bytes(error), "little") & _mask(table["r"])
    out = 0
    for position in range(table["r"]):
        if (e >> position) & 1:
            out ^= _rot(h, position, table["r"])
    return out.to_bytes(table["r_bytes"], "little")


def _counters(h, s, r):
    counts = []
    for position in range(r):
        counts.append(bin(s & _rot(h, position, r)).count("1"))
    return counts


def bitflip_step(public_key, syndrome_bytes, error, name=None):
    """Run one bit flipping round and report what it flipped."""
    decoded = decode_public_key(public_key)
    table = parameters(decoded["name"] if name is None else name)
    r = table["r"]
    if len(bytes(error)) != table["r_bytes"] or len(bytes(syndrome_bytes)) != (
        table["r_bytes"]
    ):
        raise ValueError(ERROR)
    h = int.from_bytes(decoded["h"], "little") & _mask(r)
    s = int.from_bytes(bytes(syndrome_bytes), "little") & _mask(r)
    current = int.from_bytes(bytes(error), "little") & _mask(r)
    threshold = table["threshold"]
    flipped = []
    residual = s
    for position, count in enumerate(_counters(h, s, r)):
        if count > threshold:
            flipped.append(position)
            current ^= 1 << position
            residual ^= _rot(h, position, r)
    return {
        "error": current.to_bytes(table["r_bytes"], "little"),
        "syndrome": residual.to_bytes(table["r_bytes"], "little"),
        "flipped": tuple(flipped),
    }


def decode_trace(public_key, syndrome_bytes, name=None):
    """Run the bit flipping rounds, stopping at zero syndrome or the budget."""
    decoded = decode_public_key(public_key)
    table = parameters(decoded["name"] if name is None else name)
    r = table["r"]
    current = bytes(table["r_bytes"])
    s = bytes(syndrome_bytes)
    rounds = []
    converged = False
    for _ in range(table["max_iter"]):
        step = bitflip_step(public_key, s, current, table["name"])
        current = step["error"]
        s = step["syndrome"]
        rounds.append(
            {
                "flipped": step["flipped"],
                "weight": weight(current, table["name"]),
                "zero": s == bytes(table["r_bytes"]),
            }
        )
        if s == bytes(table["r_bytes"]):
            converged = True
            break
    return {
        "name": table["name"],
        "rounds": rounds,
        "iterations": len(rounds),
        "error": current,
        "converged": converged,
        "weight": weight(current, table["name"]),
    }


def encapsulate(public_key, error, salt=None):
    """Build the ciphertext and the shared secret for a given error vector."""
    decoded = decode_public_key(public_key)
    table = parameters(decoded["name"])
    error_bytes = bytes(error)
    if len(error_bytes) != table["r_bytes"]:
        raise ValueError(ERROR)
    if not _canonical(error_bytes, table["r"]):
        raise ValueError(ERROR)
    if weight(error_bytes, decoded["name"]) != table["t"]:
        raise ValueError(ERROR)
    s = syndrome(public_key, error_bytes)
    if salt is None:
        salt_bytes = _xof(b"bike-salt", s + error_bytes, SALT_LEN)
    else:
        salt_bytes = bytes(salt)
    if len(salt_bytes) != SALT_LEN:
        raise ValueError(ERROR)
    return {
        "name": decoded["name"],
        "ciphertext": s + salt_bytes,
        "shared_secret": _h(b"bike-ss|" + s + error_bytes + salt_bytes),
        "state": "encapsulated",
    }


def decode_ciphertext(ciphertext, name=DEFAULT_SET):
    """Split a ciphertext into its syndrome and its salt."""
    table = parameters(name)
    data = bytes(ciphertext)
    if len(data) != table["ct_len"]:
        raise ValueError(ERROR)
    return {
        "name": name,
        "syndrome": data[: table["r_bytes"]],
        "salt": data[table["r_bytes"] :],
    }


def open_kem_session(public_key, ciphertext, policy="strict"):
    """Decode a ciphertext and settle the shared secret, or reject it."""
    if policy not in ("strict", "reject"):
        raise ValueError(ERROR)
    stages = ["parse", "shape", "weight", "decode", "verify", "settle"]
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "name": None,
        "shared_secret": None,
        "implicit": False,
        "stages": ["parse"],
        "rounds": 0,
    }
    try:
        decoded = decode_public_key(public_key)
    except ValueError:
        result["reason"] = "malformed_public_key"
        return result
    table = parameters(decoded["name"])
    result["name"] = decoded["name"]
    result["stage"] = "shape"
    data = bytes(ciphertext)
    if len(data) != table["ct_len"]:
        result["reason"] = "malformed_ciphertext"
        result["stages"] = stages[:2]
        return result
    syndrome_bytes = data[: table["r_bytes"]]
    salt = data[table["r_bytes"] :]
    result["stage"] = "weight"
    if len(salt) != SALT_LEN:
        result["reason"] = "malformed_ciphertext"
        result["stages"] = stages[:3]
        return result
    if not _canonical(syndrome_bytes, table["r"]):
        result["reason"] = "non_canonical_vector"
        result["stages"] = stages[:3]
        return result
    trace = decode_trace(public_key, syndrome_bytes)
    result["rounds"] = trace["iterations"]
    result["stage"] = "decode"
    if not trace["converged"]:
        result["stage"] = "verify"
        result["reason"] = "decode_failure"
        if policy == "reject":
            result["stages"] = stages[:5]
            return result
        result["state"] = "implicit_rejected"
        result["implicit"] = True
        result["shared_secret"] = _h(
            b"bike-implicit|" + decoded["seed"] + data
        )
        result["stages"] = stages
        return result
    result["stage"] = "verify"
    if trace["weight"] != table["t"]:
        result["reason"] = "bad_weight"
        result["stages"] = stages[:5]
        return result
    result["state"] = "accepted"
    result["stage"] = "settle"
    result["stages"] = stages
    result["shared_secret"] = _h(
        b"bike-ss|" + syndrome_bytes + trace["error"] + salt
    )
    return result
