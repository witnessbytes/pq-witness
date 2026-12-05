"""Bitcoin transaction serialization and BIP-141 weight.

Byte counts come from the serializer. Callers pass script and witness
bytes; this module does not know about post-quantum schemes.
"""

from __future__ import annotations

from dataclasses import dataclass


def compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative compact size")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def witness_stack_bytes(items: list[bytes]) -> bytes:
    out = bytearray(compact_size(len(items)))
    for item in items:
        out += compact_size(len(item))
        out += item
    return bytes(out)


@dataclass(frozen=True)
class TxParts:
    """A non-coinbase transaction with one input and one or more outputs."""

    version: int
    prev_txid: bytes  # 32 bytes, internal order (already reversed for serialization)
    prev_index: int
    sequence: int
    outputs: tuple[tuple[int, bytes], ...]  # (value_sats, script_pubkey)
    witness_items: tuple[bytes, ...] | None
    locktime: int = 0

    def base_bytes(self) -> bytes:
        out = bytearray()
        out += self.version.to_bytes(4, "little")
        out += compact_size(1)
        out += self.prev_txid
        out += self.prev_index.to_bytes(4, "little")
        out += compact_size(0)  # empty scriptSig
        out += self.sequence.to_bytes(4, "little")
        out += compact_size(len(self.outputs))
        for value, spk in self.outputs:
            out += value.to_bytes(8, "little")
            out += compact_size(len(spk))
            out += spk
        out += self.locktime.to_bytes(4, "little")
        return bytes(out)

    def witness_bytes(self) -> bytes:
        """Marker, flag, and the single input's witness stack."""
        if self.witness_items is None:
            return b""
        return b"\x00\x01" + witness_stack_bytes(list(self.witness_items))

    def serialize(self) -> bytes:
        base = self.base_bytes()
        wit = self.witness_bytes()
        if not wit:
            return base
        # version | marker | flag | vin | vout | witness stack | locktime
        locktime = base[-4:]
        body = base[4:-4]
        return base[:4] + wit[:2] + body + wit[2:] + locktime

    def weight(self) -> int:
        """BIP-141 weight: base*3 + total = base*4 + witness_bytes."""
        base = self.base_bytes()
        wit = self.witness_bytes()
        return len(base) * 4 + len(wit)

    def vsize(self) -> int:
        """Ceiling virtual size, matching Bitcoin Core GetVirtualTransactionSize."""
        scale = 4
        w = self.weight()
        return (w + scale - 1) // scale


def p2tr_scriptpubkey(program32: bytes) -> bytes:
    if len(program32) != 32:
        raise ValueError("P2TR program must be 32 bytes")
    return bytes([0x51, 0x20]) + program32


def p2mr_scriptpubkey(program32: bytes) -> bytes:
    """BIP-360 scriptPubKey: OP_2 PUSH32 <merkle root>. OP_2 is 0x52."""
    if len(program32) != 32:
        raise ValueError("P2MR program must be 32 bytes")
    return bytes([0x52, 0x20]) + program32


def p2wpkh_scriptpubkey(program20: bytes) -> bytes:
    if len(program20) != 20:
        raise ValueError("P2WPKH program must be 20 bytes")
    return bytes([0x00, 0x14]) + program20


def p2wsh_scriptpubkey(witness_script: bytes) -> bytes:
    import hashlib

    return bytes([0x00, 0x20]) + hashlib.sha256(witness_script).digest()


def minimal_witness_coinbase() -> tuple[bytes, bytes, int]:
    """Minimum-width coinbase that carries a BIP-141 witness commitment.

    Returns (base_serialization, witness_including_marker_flag, weight).

    The 32-byte commitment hash is a width placeholder of the size BIP-141
    requires (the script starts with 6a24aa21a9ed). It is not a computed
    witness merkle root. The height push is a 3-byte BIP-34 integer, which
    covers heights below 2^24. Both choices are encoding widths from the
    consensus rules, not measurements.
    """
    # Height 900000 = 0x0dbba0, minimally encoded CScriptNum, little-endian.
    height = (900_000).to_bytes(3, "little")
    scriptsig = compact_size(len(height)) + height  # 0x03 || 3 bytes
    commitment_script = bytes.fromhex("6a24aa21a9ed") + (b"\x00" * 32)
    if len(commitment_script) != 38:
        raise RuntimeError("witness commitment script must be 38 bytes")
    spk_pay = p2wpkh_scriptpubkey(b"\x11" * 20)
    base = bytearray()
    base += (2).to_bytes(4, "little")
    base += compact_size(1)
    base += b"\x00" * 32
    base += b"\xff\xff\xff\xff"
    base += compact_size(len(scriptsig))
    base += scriptsig
    base += b"\xff\xff\xff\xff"
    base += compact_size(2)
    base += (50 * 10**8).to_bytes(8, "little")
    base += compact_size(len(spk_pay))
    base += spk_pay
    base += (0).to_bytes(8, "little")
    base += compact_size(len(commitment_script))
    base += commitment_script
    base += (0).to_bytes(4, "little")
    witness = b"\x00\x01" + witness_stack_bytes([b"\x00" * 32])
    weight = len(base) * 4 + len(witness)
    return bytes(base), witness, weight


def sized_tx(n_in: int, n_out: int, witness_items: list[bytes], script_pubkey: bytes) -> dict[str, int]:
    """Serialize an n-input, n-output segwit transaction and return its weight.

    Every input uses the same witness stack and an empty scriptSig. Every
    output uses the same scriptPubKey. The previous outpoints and amounts
    are zero; they do not change the byte count.
    """
    if n_in < 1 or n_out < 1:
        raise ValueError("need at least one input and one output")
    stack = witness_stack_bytes(witness_items)
    base = bytearray()
    base += (2).to_bytes(4, "little")
    base += compact_size(n_in)
    one_in = b"\x00" * 32 + (0).to_bytes(4, "little") + compact_size(0) + (0xFFFFFFFF).to_bytes(4, "little")
    base += one_in * n_in
    base += compact_size(n_out)
    one_out = (0).to_bytes(8, "little") + compact_size(len(script_pubkey)) + script_pubkey
    base += one_out * n_out
    base += (0).to_bytes(4, "little")
    witness = b"\x00\x01" + stack * n_in
    weight = len(base) * 4 + len(witness)
    return {
        "n_in": n_in,
        "n_out": n_out,
        "base_bytes": len(base),
        "witness_bytes": len(witness),
        "weight": weight,
        "vsize": (weight + 3) // 4,
        "witness_bytes_per_input": len(stack),
    }


def one_in_two_out(script_len: int, witness_items: list[bytes]) -> TxParts:
    """Template used by the block-weight model: 1 input, 2 outputs.

    Both outputs use `script_len`-byte scriptPubKeys. The previous outpoint
    is 32 zero bytes; its content does not affect the byte count.
    """
    spk = bytes([0x00]) * script_len
    # Real scriptPubKeys are not all zeros, but the length is what weight uses.
    return TxParts(
        version=2,
        prev_txid=b"\x00" * 32,
        prev_index=0,
        sequence=0xFFFFFFFF,
        outputs=((100_000, spk), (90_000, spk)),
        witness_items=tuple(witness_items),
    )
