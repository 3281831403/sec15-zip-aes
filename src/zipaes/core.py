"""ZIP AES gate: WinZip AES metadata, entry names, payload sizes and policy.

The validator runs five phases in order:

``archive`` -> ``entries`` -> ``crypto`` -> ``payload`` -> ``policy``.

A rejection carries the phase that failed; ``check_archive`` reports only the
phases traversed up to and including that phase and rolls every aggregate
back to its empty value.  Input documents are never mutated.
"""

from __future__ import annotations

ERROR = "invalid aes zip"
STAGES = ("archive", "entries", "crypto", "payload", "policy")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
METHODS = (0, 8, 99)
AES_METHOD = 99
VERSIONS = (1, 2)
STRENGTHS = (1, 2, 3)
SALT_BYTES = {1: 8, 2: 12, 3: 16}
VERIFIER_BYTES = 2
VENDOR = "AE"
MAX_ENTRIES = 8
MAX_NAME = 64
MAX_SIZE = 1_000_000
MAX_CRC = 4_294_967_295

# Printable ASCII spans 0x20 (space) through 0x7E (tilde); 0x7F is DEL and
# the C0 controls are not printable.
PRINTABLE_ASCII_MIN = 0x20
PRINTABLE_ASCII_MAX = 0x7E


class Reject(ValueError):
    """Validation failure that remembers the stage which rejected the input."""

    def __init__(self, stage):
        super().__init__(ERROR)
        self.stage = stage


def _count(value, low, high, stage):
    if not isinstance(value, int) or isinstance(value, bool):
        raise Reject(stage)
    if not low <= value <= high:
        raise Reject(stage)
    return value


def _valid_name(name):
    """Name rule: 1..64 printable ASCII, inside the archive, no traversal."""
    if not isinstance(name, str):
        return False
    if not 1 <= len(name) <= MAX_NAME:
        return False
    if any(
        ord(ch) < PRINTABLE_ASCII_MIN or ord(ch) > PRINTABLE_ASCII_MAX
        for ch in name
    ):
        return False
    # A slash may only separate path segments; the name may not anchor either
    # end with one, may not contain a backslash, and no segment may be "..".
    if name.startswith("/") or name.endswith("/"):
        return False
    if "\\" in name:
        return False
    if any(segment == ".." for segment in name.split("/")):
        return False
    return True


def profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the stage order and the AES budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "methods": list(METHODS),
        "versions": list(VERSIONS),
        "strengths": list(STRENGTHS),
        "salt_bytes": dict(SALT_BYTES),
        "verifier_bytes": VERIFIER_BYTES,
        "max_entries": MAX_ENTRIES,
    }


def parse_archive(archive):
    """Validate the archive header and the entry shape.

    Returns a fresh normalized document; the caller's object is not modified.
    """
    if not isinstance(archive, dict):
        raise Reject("archive")
    if set(archive) != {"entries"}:
        raise Reject("archive")
    entries = archive["entries"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ENTRIES:
        raise Reject("entries")
    kept = []
    for raw in entries:
        if not isinstance(raw, dict):
            raise Reject("entries")
        if set(raw) != {"name", "method", "crc", "sizes", "aes"}:
            raise Reject("entries")
        if not isinstance(raw["name"], str):
            raise Reject("entries")
        method = raw["method"]
        if not isinstance(method, int) or isinstance(method, bool):
            raise Reject("entries")
        if method not in METHODS:
            raise Reject("entries")
        crc = _count(raw["crc"], 0, MAX_CRC, "entries")
        sizes = raw["sizes"]
        if not isinstance(sizes, dict) or set(sizes) != {
            "compressed",
            "uncompressed",
        }:
            raise Reject("entries")
        compressed = _count(sizes["compressed"], 1, MAX_SIZE, "entries")
        uncompressed = _count(sizes["uncompressed"], 1, MAX_SIZE, "entries")
        aes = raw["aes"]
        if aes is not None:
            if not isinstance(aes, dict):
                raise Reject("entries")
            if set(aes) != {
                "version",
                "strength",
                "vendor",
                "salt",
                "verifier",
                "encrypted",
            }:
                raise Reject("entries")
            if not isinstance(aes["version"], int) or isinstance(
                aes["version"], bool
            ) or aes["version"] not in VERSIONS:
                raise Reject("crypto")
            if not isinstance(aes["strength"], int) or isinstance(
                aes["strength"], bool
            ) or aes["strength"] not in STRENGTHS:
                raise Reject("crypto")
            if aes["vendor"] != VENDOR:
                raise Reject("crypto")
            if not isinstance(aes["encrypted"], bool):
                raise Reject("crypto")
            salt = _count(aes["salt"], 0, 64, "crypto")
            verifier = _count(aes["verifier"], 0, 64, "crypto")
            aes = {
                "version": aes["version"],
                "strength": aes["strength"],
                "vendor": aes["vendor"],
                "salt": salt,
                "verifier": verifier,
                "encrypted": aes["encrypted"],
            }
        kept.append(
            {
                "name": raw["name"],
                "method": method,
                "crc": crc,
                "sizes": {
                    "compressed": compressed,
                    "uncompressed": uncompressed,
                },
                "aes": aes,
            }
        )
    return {"entries": kept}


def entry_names(archive):
    """Entry names in archive order; name rules and duplicates reject."""
    state = parse_archive(archive)
    names = []
    seen = set()
    for entry in state["entries"]:
        name = entry["name"]
        if not _valid_name(name):
            raise Reject("entries")
        if name in seen:
            raise Reject("entries")
        seen.add(name)
        names.append(name)
    return names


def aes_params(entry):
    """AES metadata of one entry.

    Plaintext entries (no AES record and a non-AES method) return ``None``.
    Every AES cross-constraint — method coupling, the AE version/CRC pairing,
    the strength-dependent salt length, the two-byte verifier and the
    encrypted flag — is enforced here and reported at the ``crypto`` phase.
    """
    aes = entry["aes"]
    method = entry["method"]

    # Method 99 is reserved for AES records; the two must agree.
    if aes is None:
        if method == AES_METHOD:
            raise Reject("crypto")
        return None
    if method != AES_METHOD:
        raise Reject("crypto")
    if not isinstance(aes, dict):
        raise Reject("crypto")

    version = aes["version"]
    strength = aes["strength"]
    crc = entry["crc"]

    # AE-2 never carries a CRC; AE-1 always carries a non-zero CRC-32.
    if version == 2 and crc != 0:
        raise Reject("crypto")
    if version == 1 and crc == 0:
        raise Reject("crypto")

    if aes["vendor"] != VENDOR:
        raise Reject("crypto")
    if aes["encrypted"] is not True:
        raise Reject("crypto")

    expected_salt = SALT_BYTES.get(strength)
    if expected_salt is None or aes["salt"] != expected_salt:
        raise Reject("crypto")
    if aes["verifier"] != VERIFIER_BYTES:
        raise Reject("crypto")

    compressed = entry["sizes"]["compressed"]
    return {
        "version": version,
        "strength": strength,
        "salt": aes["salt"],
        "payload": compressed - aes["salt"] - VERIFIER_BYTES,
    }


def payload_size(entry):
    """Payload bytes after removing the salt and the verifier from compressed."""
    params = aes_params(entry)
    compressed = entry["sizes"]["compressed"]
    if params is None:
        # No AES record: the whole compressed length is the payload.
        return compressed
    payload = compressed - params["salt"] - VERIFIER_BYTES
    if payload < 1:
        raise Reject("payload")
    if payload > compressed:
        raise Reject("payload")
    return payload


def _reject(stage, reason, policy):
    """Build a rolled-back rejection report; only walked stages are listed."""
    traversed = STAGES.index(stage) + 1 if stage in STAGES else len(STAGES)
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[:traversed]),
        "policy": policy,
        "entries": 0,
        "aes": 0,
        "strengths": [],
        "payload": 0,
        "names": [],
    }


def check_archive(archive, policy=DEFAULT_POLICY):
    """Run the five phases in order and return the gate report."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    reasons = {
        "archive": "archive_shape",
        "entries": "entry_shape",
        "crypto": "aes_metadata",
        "payload": "payload_size",
    }
    try:
        state = parse_archive(archive)
        names = entry_names(archive)
        params = [aes_params(entry) for entry in state["entries"]]
        sizes = [payload_size(entry) for entry in state["entries"]]
    except Reject as exc:
        return _reject(exc.stage, reasons[exc.stage], policy)

    strengths = sorted(
        {item["strength"] for item in params if item is not None}
    )

    if policy == "strict":
        # Strict: every entry must be encrypted, at strength exactly 3.
        if any(item is None for item in params):
            return _reject("policy", "strength_policy", policy)
        if any(item["strength"] != 3 for item in params):
            return _reject("policy", "strength_policy", policy)
    else:
        # Relaxed: plaintext entries are allowed; encrypted entries must be
        # at strength 2 or 3.
        if any(
            item is not None and item["strength"] < 2 for item in params
        ):
            return _reject("policy", "strength_policy", policy)

    return {
        "state": "valid",
        "stage": "policy",
        "reason": "",
        "stages": list(STAGES),
        "policy": policy,
        "entries": len(state["entries"]),
        "aes": sum(1 for item in params if item is not None),
        "strengths": strengths,
        "payload": sum(sizes),
        "names": names,
    }
