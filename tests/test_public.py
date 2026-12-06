"""Public smoke tests for the ZIP AES metadata exercise."""

from __future__ import annotations

import pytest

from zipaes import (
    SALT_BYTES,
    STAGES,
    aes_params,
    check_archive,
    entry_names,
    parse_archive,
    payload_size,
    profile,
)


def aes(version=2, strength=3, salt=None, verifier=2, vendor="AE", encrypted=True):
    return {
        "version": version,
        "strength": strength,
        "vendor": vendor,
        "salt": SALT_BYTES[strength] if salt is None else salt,
        "verifier": verifier,
        "encrypted": encrypted,
    }


def entry(name="a.txt", method=99, crc=0, compressed=100, uncompressed=200,
          aes_meta="default"):
    return {
        "name": name,
        "method": method,
        "crc": crc,
        "sizes": {"compressed": compressed, "uncompressed": uncompressed},
        "aes": aes() if aes_meta == "default" else aes_meta,
    }


def archive(entries=None):
    return {"entries": list(entries if entries is not None else [entry()])}


def test_profile_and_aes_crc_rule():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["salt_bytes"] == {1: 8, 2: 12, 3: 16}
    assert prof["max_entries"] == 8
    assert aes_params(entry())["version"] == 2
    with pytest.raises(ValueError):
        aes_params(entry(crc=7))
    with pytest.raises(ValueError):
        profile("loose")


def test_entry_names_must_stay_inside_the_archive():
    assert entry_names(archive([entry("a.txt"), entry("dir/b.txt")])) == [
        "a.txt",
        "dir/b.txt",
    ]
    with pytest.raises(ValueError):
        entry_names(archive([entry("a/../b.txt")]))
    with pytest.raises(ValueError):
        entry_names(archive([entry("a.txt"), entry("a.txt")]))
    out = check_archive(archive([entry("/etc/passwd")]))
    assert out["stage"] == "entries" and out["stages"] == list(STAGES[:2])


def test_salt_and_verifier_lengths():
    assert aes_params(entry(aes_meta=aes(strength=1)))["salt"] == 8
    assert aes_params(entry(aes_meta=aes(strength=2)))["salt"] == 12
    with pytest.raises(ValueError):
        aes_params(entry(aes_meta=aes(strength=3, salt=8)))
    with pytest.raises(ValueError):
        aes_params(entry(aes_meta=aes(verifier=3)))
    assert payload_size(entry()) == 82


def test_payload_arithmetic():
    assert payload_size(entry()) == 100 - 16 - 2
    assert payload_size(entry(aes_meta=None, method=8)) == 100
    with pytest.raises(ValueError):
        payload_size(entry(compressed=18))
    assert payload_size(entry(compressed=19)) == 1
    with pytest.raises(ValueError):
        payload_size(entry(compressed=17))


def test_strength_policy():
    assert check_archive(archive())["state"] == "valid"
    weak = archive([entry(aes_meta=aes(strength=2))])
    assert check_archive(weak)["stage"] == "policy"
    assert check_archive(weak, "relaxed")["state"] == "valid"
    plain = archive([entry(method=8, aes_meta=None)])
    assert check_archive(plain)["stage"] == "policy"
    assert check_archive(plain, "relaxed")["state"] == "valid"