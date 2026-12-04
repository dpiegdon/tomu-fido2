# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""AES-256-CBC, SHA-256, HMAC, SHA-512 and Ed25519 against independent
implementations."""
import hashlib
import hmac
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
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


def test_sha512(dev):
    # every padding case: 111 and 112 bytes are the edge of one block
    for n in list(range(0, 260)) + [1000, 4095, 4096, 4097]:
        m = os.urandom(n)
        assert dev.sha512(m) == hashlib.sha512(m).digest(), n
    assert dev.sha512(b"abc").hex() == (
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")


# RFC 8032, 7.1: secret key, public key, message, signature
RFC8032 = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    # TEST 1024
    ("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
     "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
     "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98"
     "fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8"
     "79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d"
     "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc"
     "1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe"
     "ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e"
     "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef"
     "efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7"
     "aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1"
     "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2"
     "d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24"
     "554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270"
     "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc"
     "2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07"
     "07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba"
     "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a"
     "ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429e"
     "c96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7"
     "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c"
     "42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8"
     "ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df"
     "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08"
     "d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649"
     "de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4"
     "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a3"
     "2ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e"
     "6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f"
     "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5"
     "0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1"
     "369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d"
     "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c"
     "0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0",
     "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350"
     "aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03"),
    # TEST SHA(abc): the message is SHA-512 ("abc")
    ("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     hashlib.sha512(b"abc").hexdigest(),
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
     "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"),
]


@pytest.mark.parametrize("vec", RFC8032, ids=["1", "2", "3", "1024", "abc"])
def test_ed25519_rfc8032(dev, vec):
    sk, pk, msg, sig = (bytes.fromhex(x) for x in vec)
    assert dev.ed25519_public(sk) == pk
    # the message in two parts, split anywhere; the public key computed
    # by the signing function or passed in
    for split in sorted({0, len(msg) // 2, len(msg)}):
        for with_pub in (False, True):
            assert dev.ed25519_sign(sk, msg, split, with_pub) == sig


def ed_raw(pub):
    return pub.public_bytes(serialization.Encoding.Raw,
                            serialization.PublicFormat.Raw)


def test_ed25519_random(dev):
    """Random keys and messages against python cryptography (OpenSSL)."""
    for n in list(range(0, 300, 7)) + [1023, 2000]:
        sk = os.urandom(32)
        k = Ed25519PrivateKey.from_private_bytes(sk)
        msg = os.urandom(n)
        pub = dev.ed25519_public(sk)
        assert pub == ed_raw(k.public_key())
        sig = dev.ed25519_sign(sk, msg, n // 3, n & 1)
        assert sig == k.sign(msg)
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)


def test_ed25519_edge_keys(dev):
    """Seeds whose expanded scalars or nonces have extreme bit patterns
    are as likely as any other; these at least exercise all-zero and
    all-one seeds and messages."""
    for sk in (bytes(32), b"\xff" * 32, b"\x01" + bytes(31)):
        k = Ed25519PrivateKey.from_private_bytes(sk)
        for msg in (b"", bytes(64), b"\xff" * 200):
            assert dev.ed25519_public(sk) == ed_raw(k.public_key())
            assert dev.ed25519_sign(sk, msg) == k.sign(msg)
