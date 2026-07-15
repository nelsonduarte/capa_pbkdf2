#!/usr/bin/env python3
"""PBKDF2-HMAC-SHA256 debug oracle for capa_pbkdf2.

This is NOT Capa code and is never loaded by the toolchain (the compiler
only reads .capa modules). It is a debug anchor: a from-scratch PBKDF2
mirroring the exact decomposition in pbkdf2.capa (INT(i) big-endian, the
U_1..U_c chain, the T_i = XOR fold, block concatenation + truncation),
cross-checked against Python's hashlib. Run it to (re)generate the hex
vectors asserted in tests/test_pbkdf2.capa.

`.gitattributes` marks tools/ export-ignore, so this stays out of the
SLSA-attested release tarball.
"""

import hashlib
import hmac


def _prf(password: bytes, message: bytes) -> bytes:
    """HMAC-SHA256, the PBKDF2 PRF (32-byte output)."""
    return hmac.new(password, message, hashlib.sha256).digest()


def _int_be(i: int) -> bytes:
    """4-octet big-endian block index, INT(i) in RFC 8018."""
    return i.to_bytes(4, "big")


def _block(password: bytes, salt: bytes, iterations: int, i: int) -> bytes:
    """T_i = U_1 xor U_2 xor ... xor U_c."""
    u = _prf(password, salt + _int_be(i))
    t = bytearray(u)
    for _ in range(1, iterations):
        u = _prf(password, u)
        for k in range(len(t)):
            t[k] ^= u[k]
    return bytes(t)


def pbkdf2_sha256(password: bytes, salt: bytes, iterations: int, dk_len: int) -> bytes:
    """From-scratch PBKDF2-HMAC-SHA256, mirroring pbkdf2.capa."""
    if iterations <= 0 or dk_len <= 0:
        return b""
    out = bytearray()
    i = 1
    while len(out) < dk_len:
        out += _block(password, salt, iterations, i)
        i += 1
    return bytes(out[:dk_len])


def _check(password: bytes, salt: bytes, iterations: int, dk_len: int) -> str:
    mine = pbkdf2_sha256(password, salt, iterations, dk_len)
    lib = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dk_len)
    assert mine == lib, (mine.hex(), lib.hex())
    return mine.hex()


if __name__ == "__main__":
    vectors = [
        (b"password", b"salt", 1, 32),
        (b"password", b"salt", 2, 32),
        (b"password", b"salt", 4096, 32),
        (b"passwordPASSWORDpassword",
         b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 40),
        (b"password", b"salt", 2, 64),
        (b"password", b"salt", 1, 20),
        ("café".encode("utf-8"), b"NaCl", 4, 32),
        (b"hunter2", b"somesalt", 4096, 32),
    ]
    for password, salt, iterations, dk_len in vectors:
        digest = _check(password, salt, iterations, dk_len)
        print(f"c={iterations:<5} dkLen={dk_len:<3} {digest}")
