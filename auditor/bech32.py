"""BIP-173 / BIP-350 segwit address encoding. Used by the regtest harness."""

from __future__ import annotations

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values: list[int]) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generator[i]
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _create_checksum(hrp: str, data: list[int], bech32m: bool) -> list[int]:
    const = 0x2BC830A3 if bech32m else 1
    polymod = _polymod(_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(data: bytes, from_bits: int, to_bits: int) -> list[int]:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << to_bits) - 1
    for value in data:
        acc = (acc << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            ret.append((acc >> bits) & maxv)
    if bits:
        ret.append((acc << (to_bits - bits)) & maxv)
    return ret


def encode_segwit(hrp: str, version: int, program: bytes) -> str:
    if not 0 <= version <= 16:
        raise ValueError("bad witness version")
    data = [version] + _convertbits(program, 8, 5)
    checksum = _create_checksum(hrp, data, bech32m=version != 0)
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)
