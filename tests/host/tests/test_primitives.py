# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""AES-256-CBC, SHA-256 and HMAC against independent implementations."""
import hashlib
import hmac
import os

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def test_aes_fips197(dev):
    # FIPS-197 Appendix C.3, AES-256 (one block with zero IV = ECB)
    key = bytes(range(32))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
    assert dev.aes(key, pt, 0) == ct
    assert dev.aes(key, ct, 1) == pt


def test_aes_sp800_38a_cbc(dev):
    # NIST SP 800-38A F.2.5 CBC-AES256 uses a non-zero IV; with the zero
    # IV of PIN protocol 1 we fold the IV into the first plaintext block.
    key = bytes.fromhex("603deb1015ca71be2b73aef0857d7781"
                        "1f352c073b6108d72d9810a30914dff4")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"
                       "ae2d8a571e03ac9c9eb76fac45af8e51"
                       "30c81c46a35ce411e5fbc1191a0a52ef"
                       "f69f2445df4f9b17ad2b417be66c3710")
    ct = bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
                       "9cfc4e967edb808d679f777bc6702c7d"
                       "39f23369a9d9bacfa530e26304231461"
                       "b2eb05e2c39be9fcda6c19078c6a9d1b")
    first = bytes(a ^ b for a, b in zip(pt[:16], iv))
    assert dev.aes(key, first + pt[16:], 0) == ct
    out = dev.aes(key, ct, 1)
    assert bytes(a ^ b for a, b in zip(out[:16], iv)) + out[16:] == pt


@pytest.mark.parametrize("blocks", [1, 2, 3, 4, 8, 64])
def test_aes_cbc_random(dev, blocks):
    for _ in range(20):
        key = os.urandom(32)
        pt = os.urandom(16 * blocks)
        enc = Cipher(algorithms.AES(key), modes.CBC(b"\0" * 16)).encryptor()
        ct = enc.update(pt) + enc.finalize()
        assert dev.aes(key, pt, 0) == ct
        assert dev.aes(key, ct, 1) == pt


def test_sha256(dev):
    for n in list(range(0, 140)) + [255, 256, 1000, 4095, 4096, 4097]:
        m = os.urandom(n)
        assert dev.sha256(m) == hashlib.sha256(m).digest(), n
    assert dev.sha256(b"abc").hex() == \
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_hmac(dev):
    for n in list(range(0, 140, 7)) + [1000]:
        k = os.urandom(32)
        m = os.urandom(n)
        assert dev.hmac(k, m) == hmac.new(k, m, hashlib.sha256).digest()
