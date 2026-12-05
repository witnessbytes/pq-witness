"""Parse raw transactions and check each against Bitcoin Core v32.1 relay rules, statically.

The parser is this repository's own. Each rule names the constant and the file:line in the vendored v32.1 source
(`auditor.hashlock.limits`). A static check lists every rule a transaction breaks; a node only reports the first one
it meets, so `auditor.hashlock.regtest` records the node's own reason next to this list.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

OP_0, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, OP_1NEGATE, OP_1, OP_16 = 0x00, 0x4C, 0x4D, 0x4E, 0x4F, 0x51, 0x60
OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY = 0xAC, 0xAD, 0xAE, 0xAF
OP_CODESEPARATOR, OP_RETURN, OP_SIZE = 0xAB, 0x6A, 0x82


def _compact(b: bytes, i: int) -> tuple[int, int]:
    p = b[i]
    if p < 0xFD:
        return p, i + 1
    w = {0xFD: 2, 0xFE: 4, 0xFF: 8}[p]
    return int.from_bytes(b[i + 1 : i + 1 + w], "little"), i + 1 + w


@dataclass
class TxIn:
    prev_txid: str
    prev_vout: int
    script_sig: bytes
    sequence: int
    witness: list[bytes] = field(default_factory=list)


@dataclass
class Tx:
    version: int
    inputs: list[TxIn]
    outputs: list[tuple[int, bytes]]
    locktime: int
    raw: bytes
    base_size: int

    @property
    def weight(self) -> int:
        return self.base_size * 3 + len(self.raw)

    @property
    def vsize(self) -> int:
        return -(-self.weight // 4)

    @property
    def txid(self) -> str:
        return self._txid


def parse_tx(raw: bytes, offset: int = 0, strict: bool = True) -> Tx:
    """Parse one transaction starting at `offset`; with strict=False trailing bytes are allowed and `tx.end` is set."""
    version = int.from_bytes(raw[offset : offset + 4], "little")
    i = offset + 4
    segwit = raw[i] == 0 and raw[i + 1] != 0
    if segwit:
        i += 2
    start = i
    n_in, i = _compact(raw, i)
    ins = []
    for _ in range(n_in):
        prev = raw[i : i + 32][::-1].hex()
        vout = int.from_bytes(raw[i + 32 : i + 36], "little")
        i += 36
        l, i = _compact(raw, i)
        ss = raw[i : i + l]
        i += l
        seq = int.from_bytes(raw[i : i + 4], "little")
        i += 4
        ins.append(TxIn(prev, vout, ss, seq))
    n_out, i = _compact(raw, i)
    outs = []
    for _ in range(n_out):
        v = int.from_bytes(raw[i : i + 8], "little")
        i += 8
        l, i = _compact(raw, i)
        outs.append((v, raw[i : i + l]))
        i += l
    end_outputs = i
    if segwit:
        for tin in ins:
            n, i = _compact(raw, i)
            for _ in range(n):
                l, i = _compact(raw, i)
                tin.witness.append(raw[i : i + l])
                i += l
    locktime = int.from_bytes(raw[i : i + 4], "little")
    i += 4
    if strict and i != len(raw):
        raise ValueError("trailing bytes")
    stripped = raw[offset : offset + 4] + raw[start:end_outputs] + raw[i - 4 : i]
    tx = Tx(version, ins, outs, locktime, bytes(raw[offset:i]), len(stripped))
    tx.end = i
    tx._txid = hashlib.sha256(hashlib.sha256(stripped).digest()).digest()[::-1].hex()
    return tx


def iter_block_txs(block: bytes):
    """Yield every transaction of a serialized block (80-byte header, count, transactions)."""
    n, i = _compact(block, 80)
    for _ in range(n):
        tx = parse_tx(block, i, strict=False)
        i = tx.end
        yield tx
    if i != len(block):
        raise ValueError("trailing bytes after the last transaction")


def iter_ops(script: bytes):
    """Yield (opcode, pushdata or None). Raises on a truncated push."""
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if op < OP_PUSHDATA1:
            n = op
        elif op == OP_PUSHDATA1:
            n = script[i]
            i += 1
        elif op == OP_PUSHDATA2:
            n = int.from_bytes(script[i : i + 2], "little")
            i += 2
        elif op == OP_PUSHDATA4:
            n = int.from_bytes(script[i : i + 4], "little")
            i += 4
        else:
            yield op, None
            continue
        if i + n > len(script):
            raise ValueError("truncated push")
        yield op, script[i : i + n]
        i += n


@dataclass
class ScriptStats:
    bytes: int
    non_push_ops: int  # opcodes > OP_16, counted as EvalScript counts them before execution
    multisig_keys_static: int  # keys added at CHECKMULTISIG when the key count is a literal push before it
    op_count_consensus: int  # non_push_ops + multisig_keys_static: Core's nOpCount if every branch executes
    codeseparators: int
    max_push: int
    legacy_sigops: int  # GetSigOpCount(false): CHECKSIG 1, CHECKMULTISIG 20
    push_only: bool


def script_stats(script: bytes) -> ScriptStats:
    ops = list(iter_ops(script))
    non_push = sum(1 for op, d in ops if d is None and op > OP_16)
    keys = 0
    sigops = 0
    for j, (op, d) in enumerate(ops):
        if op in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
            sigops += 20
            prev = ops[j - 1] if j else None
            if prev and prev[1] is None and OP_1 <= prev[0] <= OP_16:
                keys += prev[0] - OP_1 + 1
            elif prev and prev[1] is not None and len(prev[1]) == 1:
                keys += prev[1][0]
        elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
            sigops += 1
    return ScriptStats(
        bytes=len(script),
        non_push_ops=non_push,
        multisig_keys_static=keys,
        op_count_consensus=non_push + keys,
        codeseparators=sum(1 for op, d in ops if d is None and op == OP_CODESEPARATOR),
        max_push=max((len(d) for _, d in ops if d is not None), default=0),
        legacy_sigops=sigops,
        push_only=all(d is not None or op <= OP_16 for op, d in ops),
    )


def output_type(spk: bytes) -> str:
    """Solver(): the template names Core's IsStandard accepts, or 'nonstandard'."""
    n = len(spk)
    if n == 25 and spk[:3] == b"\x76\xa9\x14" and spk[23:] == b"\x88\xac":
        return "pubkeyhash"
    if n == 23 and spk[:2] == b"\xa9\x14" and spk[22] == 0x87:
        return "scripthash"
    if n == 22 and spk[:2] == b"\x00\x14":
        return "witness_v0_keyhash"
    if n == 34 and spk[:2] == b"\x00\x20":
        return "witness_v0_scripthash"
    if n == 34 and spk[:2] == b"\x51\x20":
        return "witness_v1_taproot"
    if spk == b"\x51\x02\x4e\x73":
        return "anchor"
    if n >= 1 and spk[0] == OP_RETURN:
        return "nulldata"
    if n in (35, 67) and spk[-1] == OP_CHECKSIG and spk[0] in (33, 65):
        return "pubkey"
    if n >= 4 and spk[-1] == OP_CHECKMULTISIG and OP_1 <= spk[0] <= OP_16:
        return "multisig"
    return "nonstandard"


STANDARD_OUTPUT_TYPES = {"pubkeyhash", "scripthash", "witness_v0_keyhash", "witness_v0_scripthash", "witness_v1_taproot", "anchor", "nulldata", "pubkey", "multisig"}


def policy_findings(tx: Tx, prevouts: dict[int, tuple[int, bytes]], limits: dict) -> dict:
    """Every v32.1 relay or consensus rule this transaction breaks, from the bytes alone.

    prevouts: input index -> (value, scriptPubKey) where known. limits: name -> value from auditor.hashlock.limits."""
    L = {k: v["value"] for k, v in limits.items()}
    out: list[dict] = []

    def add(rule, kind, detail):
        out.append({"rule": rule, "kind": kind, "detail": detail})

    if tx.weight > L["MAX_STANDARD_TX_WEIGHT"]:
        add("MAX_STANDARD_TX_WEIGHT", "policy", f"weight {tx.weight}")
    for idx, (_, spk) in enumerate(tx.outputs):
        t = output_type(spk)
        if t not in STANDARD_OUTPUT_TYPES:
            add("IsStandard output type", "policy", f"output {idx}: {len(spk)}-byte script is TxoutType::NONSTANDARD (reject reason 'scriptpubkey')")
        if len(spk) > L["MAX_SCRIPT_SIZE"]:
            add("MAX_SCRIPT_SIZE", "consensus-unspendable", f"output {idx}: {len(spk)} bytes")
    inputs = []
    for idx, tin in enumerate(tx.inputs):
        row = {"index": idx, "scriptsig_bytes": len(tin.script_sig), "witness_items": len(tin.witness)}
        if len(tin.script_sig) > L["MAX_STANDARD_SCRIPTSIG_SIZE"]:
            add("MAX_STANDARD_SCRIPTSIG_SIZE", "policy", f"input {idx}: scriptSig {len(tin.script_sig)} bytes (reject reason 'scriptsig-size')")
        if tin.script_sig and not script_stats(tin.script_sig).push_only:
            add("scriptSig push-only", "policy", f"input {idx}")
        prev = prevouts.get(idx)
        if prev is not None:
            spk = prev[1]
            ptype = output_type(spk)
            row["prevout_type"] = ptype
            if ptype == "nonstandard":
                add("AreInputsStandard", "policy", f"input {idx}: spends a NONSTANDARD output (reject reason 'bad-txns-nonstandard-inputs')")
                st = script_stats(spk)
                row["executed_script"] = st.__dict__
                if st.codeseparators:
                    add("SCRIPT_VERIFY_CONST_SCRIPTCODE", "policy", f"input {idx}: {st.codeseparators} OP_CODESEPARATOR in a non-segwit script")
                if st.op_count_consensus > L["MAX_OPS_PER_SCRIPT"]:
                    add("MAX_OPS_PER_SCRIPT", "consensus", f"input {idx}: {st.op_count_consensus}")
                if st.bytes > L["MAX_SCRIPT_SIZE"]:
                    add("MAX_SCRIPT_SIZE", "consensus", f"input {idx}: {st.bytes}")
            if ptype == "witness_v0_scripthash" and tin.witness:
                ws = tin.witness[-1]
                st = script_stats(ws)
                row["executed_script"] = st.__dict__
                row["witness_item_max"] = max((len(w) for w in tin.witness[:-1]), default=0)
                if len(ws) > L["MAX_STANDARD_P2WSH_SCRIPT_SIZE"]:
                    add("MAX_STANDARD_P2WSH_SCRIPT_SIZE", "policy", f"input {idx}: {len(ws)} bytes")
                if len(tin.witness) - 1 > L["MAX_STANDARD_P2WSH_STACK_ITEMS"]:
                    add("MAX_STANDARD_P2WSH_STACK_ITEMS", "policy", f"input {idx}: {len(tin.witness) - 1}")
                if row["witness_item_max"] > L["MAX_STANDARD_P2WSH_STACK_ITEM_SIZE"]:
                    add("MAX_STANDARD_P2WSH_STACK_ITEM_SIZE", "policy", f"input {idx}: {row['witness_item_max']}")
                if st.op_count_consensus > L["MAX_OPS_PER_SCRIPT"]:
                    add("MAX_OPS_PER_SCRIPT", "consensus", f"input {idx}: {st.op_count_consensus}")
        inputs.append(row)
    return {
        "txid": tx.txid,
        "weight": tx.weight,
        "vsize": tx.vsize,
        "inputs": inputs,
        "outputs": [{"value": v, "bytes": len(s), "type": output_type(s), **({"script": script_stats(s).__dict__} if output_type(s) == "nonstandard" else {})} for v, s in tx.outputs],
        "violations": out,
        "standard": not any(v["kind"] == "policy" for v in out),
        "consensus_ok_static": not any(v["kind"].startswith("consensus") for v in out),
    }
