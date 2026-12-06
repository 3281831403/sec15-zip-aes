"""ZIP AES gate: WinZip AES metadata, entry names, payload sizes and policy."""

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
MAX_SIZE = 1000000
MAX_CRC = 4294967295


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
    """Validate the archive header and the entry shape."""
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
        if method not in METHODS:
            raise Reject("entries")
        crc = _count(raw["crc"], 0, MAX_CRC, "entries")
        sizes = raw["sizes"]
        if not isinstance(sizes, dict) or set(sizes) != {"compressed", "uncompressed"}:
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
            if aes["version"] not in VERSIONS:
                raise Reject("crypto")
            if aes["strength"] not in STRENGTHS:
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
                "sizes": {"compressed": compressed, "uncompressed": uncompressed},
                "aes": aes,
            }
        )
    return {"entries": kept}


def entry_names(archive):
    """Entry names in archive order; traversal and duplicates reject."""
    state = parse_archive(archive)
    names = []
    for entry in state["entries"]:
        name = entry["name"]
        if not 1 <= len(name) <= MAX_NAME or not name.isascii():
            raise Reject("entries")
        if name.startswith("/") or name.endswith("/"):
            raise Reject("entries")
        if "\\" in name:
            raise Reject("entries")
        names.append(name)
    return names


def aes_params(entry):
    """AES metadata of one entry; plaintext entries return None."""
    if entry["aes"] is None:
        return None
    aes = entry["aes"]
    if not aes["encrypted"]:
        raise Reject("crypto")
    if aes["salt"] not in SALT_BYTES.values():
        raise Reject("crypto")
    return {
        "version": aes["version"],
        "strength": aes["strength"],
        "salt": aes["salt"],
        "payload": entry["sizes"]["compressed"] - aes["salt"] - VERIFIER_BYTES,
    }


def payload_size(entry):
    """Encrypted payload bytes once salt and verifier are removed."""
    params = aes_params(entry)
    compressed = entry["sizes"]["compressed"]
    if params is None:
        return compressed
    payload = compressed - params["salt"]
    if payload < 1:
        raise Reject("payload")
    if payload > compressed:
        raise Reject("payload")
    return payload


def _reject(stage, reason, policy):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES),
        "policy": policy,
        "entries": 0,
        "aes": 0,
        "strengths": [],
        "payload": 0,
        "names": [],
    }


def check_archive(archive, policy=DEFAULT_POLICY):
    """Run archive, entries, crypto, payload and the strength policy."""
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
    strengths = sorted({item["strength"] for item in params if item is not None})
    if policy == "strict":
        if any(item["strength"] < 2 for item in params):
            return _reject("policy", "strength_policy", policy)
    else:
        if any(item is not None and item["strength"] < 2 for item in params):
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