"""Bitcoin Core v32.1 limits that decide whether a hash-locked spend relays, with file:line.

Values are parsed from the vendored sources (sources/upstream/bitcoin-core/v32.1, SHA-256 pinned in
sources/registry.json). Code locations are found by searching for the line text, so a different vendored release
fails loudly instead of quoting a stale line number.
"""

from __future__ import annotations

from auditor.consensus.limits import CORE, load_core_limits
from auditor.util import ROOT

NAMES = [
    "MAX_SCRIPT_SIZE",
    "MAX_OPS_PER_SCRIPT",
    "MAX_SCRIPT_ELEMENT_SIZE",
    "MAX_PUBKEYS_PER_MULTISIG",
    "MAX_STACK_SIZE",
    "MAX_STANDARD_TX_WEIGHT",
    "MAX_STANDARD_SCRIPTSIG_SIZE",
    "MAX_STANDARD_P2WSH_SCRIPT_SIZE",
    "MAX_STANDARD_P2WSH_STACK_ITEMS",
    "MAX_STANDARD_P2WSH_STACK_ITEM_SIZE",
    "MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE",
    "MAX_P2SH_SIGOPS",
    "MAX_TX_LEGACY_SIGOPS",
    "MAX_BLOCK_SIGOPS_COST",
    "MAX_BLOCK_WEIGHT",
]

# (id, file, text that must appear on the line, what it does)
CODE = [
    ("opcount", "interpreter.cpp", "opcode > OP_16 && ++nOpCount > MAX_OPS_PER_SCRIPT", "every opcode above OP_16 counts toward 201, in legacy and P2WSH scripts (consensus)"),
    ("multisig_keys", "interpreter.cpp", "if (nOpCount > MAX_OPS_PER_SCRIPT)", "CHECKMULTISIG adds its key count to the same counter (consensus)"),
    ("script_size", "interpreter.cpp", "script.size() > MAX_SCRIPT_SIZE", "10,000-byte limit for BASE and WITNESS_V0 scripts (consensus)"),
    ("codesep_const", "interpreter.cpp", "if (opcode == OP_CODESEPARATOR && sigversion == SigVersion::BASE && (flags & SCRIPT_VERIFY_CONST_SCRIPTCODE))", "OP_CODESEPARATOR in a non-segwit script fails under standard flags (policy)"),
    ("findanddelete_const", "interpreter.cpp", "if (found > 0 && (flags & SCRIPT_VERIFY_CONST_SCRIPTCODE))", "a FindAndDelete that removes bytes fails under standard flags (policy)"),
    ("const_scriptcode_standard", "policy.h", "SCRIPT_VERIFY_CONST_SCRIPTCODE |", "CONST_SCRIPTCODE is in the standard verify flags"),
    ("scriptsig_size", "policy.cpp", "if (txin.scriptSig.size() > MAX_STANDARD_SCRIPTSIG_SIZE) {", "IsStandardTx: scriptSig over 1,650 bytes is 'scriptsig-size'"),
    ("tx_weight", "policy.cpp", "if (sz > MAX_STANDARD_TX_WEIGHT) {", "IsStandardTx: weight over 400,000 is 'tx-size'"),
    ("p2wsh_script", "policy.cpp", "if (tx.vin[i].scriptWitness.stack.back().size() > MAX_STANDARD_P2WSH_SCRIPT_SIZE)", "IsWitnessStandard: witness script over 3,600 bytes"),
    ("p2wsh_items", "policy.cpp", "if (sizeWitnessStack > MAX_STANDARD_P2WSH_STACK_ITEMS)", "IsWitnessStandard: more than 100 items"),
    ("p2wsh_item_size", "policy.cpp", "if (tx.vin[i].scriptWitness.stack[j].size() > MAX_STANDARD_P2WSH_STACK_ITEM_SIZE)", "IsWitnessStandard: an item over 80 bytes"),
    ("unspendable_size", "script.h", "return (size() > 0 && *begin() == OP_RETURN) || (size() > MAX_SCRIPT_SIZE);", "IsUnspendable: an output script over 10,000 bytes is never added to the UTXO set"),
    ("output_nonstandard", "policy.cpp", 'reason = "scriptpubkey";', "IsStandardTx: an output whose template is TxoutType::NONSTANDARD is 'scriptpubkey'"),
    ("scriptsig_pushonly", "policy.cpp", 'reason = "scriptsig-not-pushonly";', "IsStandardTx: scriptSig must be push-only"),
    ("inputs_nonstandard", "policy.cpp", 'strprintf("input %u script unknown", i)', "AreInputsStandard: spending a NONSTANDARD output is 'bad-txns-nonstandard-inputs'"),
    ("witness_element", "interpreter.cpp", "if (elem.size() > MAX_SCRIPT_ELEMENT_SIZE) return set_error(serror, SCRIPT_ERR_PUSH_SIZE);", "initial witness items over 520 bytes (consensus)"),
]


def _locate(fname: str, text: str) -> tuple[int, str]:
    lines = (CORE / fname).read_text(encoding="utf-8").splitlines()
    hits = [i for i, l in enumerate(lines, start=1) if text in l]
    if not hits:
        raise RuntimeError(f"{text!r} not found in {fname}")
    return hits[0], lines[hits[0] - 1].strip()


def load() -> dict:
    consts = load_core_limits()
    out = {}
    for n in NAMES:
        if n not in consts:
            # MAX_STANDARD_TX_SIGOPS_COST and friends use expressions; the integer-literal parser skips them.
            raise RuntimeError(f"{n} not parsed")
        c = consts[n]
        out[n] = {"value": c.value, "file": c.file, "line": c.line, "text": c.text}
    code = {}
    for cid, fname, text, what in CODE:
        line, src = _locate(fname, text)
        code[cid] = {"file": str((CORE / fname).relative_to(ROOT)), "line": line, "text": src, "meaning": what}
    return {"release": "v32.1", "constants": out, "code": code}
