# Migration cost: method

`auditor migration-cost` (or `make migration-cost`) writes [`reports/migration_cost.md`](../reports/migration_cost.md)
and [`reports/migration_cost.json`](../reports/migration_cost.json). It answers two questions with byte-exact transaction
sizes:

1. How much block space and how much in fees does it take to **move** the coins whose public keys are already on chain
   into post-quantum outputs?
2. How much does it take to **spend** those new outputs later, under each post-quantum witness?

The two are separate because they depend on different things. A move spends the *old* output, so its input is an ECDSA or
Schnorr spend of P2PK, P2TR and so on. A BIP-360 P2MR output is `OP_2 PUSH32 <root>`, 34 bytes, whatever post-quantum
scheme its leaves use. The scheme's signature and key sizes are paid only when the new output is spent.

## Inputs and where they come from

| Input | Value | Source |
| --- | --- | --- |
| Outputs and satoshis per type | P2PK, bare multisig, P2TR: census. Reused P2PKH and P2WPKH: 120-output random sample, Wilson 95% for counts, bootstrap 95% for value | [`measurements/exposure.json`](../measurements/exposure.json), UTXO snapshot at height 965,000, file SHA-256 recorded there |
| ECDSA signature with sighash byte | 72 bytes (largest measured); 71 for a wallet that grinds low R | [`measurements/ecdsa_der_lengths.json`](../measurements/ecdsa_der_lengths.json), 20,000 RFC 6979 signatures from libsecp256k1, `make ecdsa-len` |
| Schnorr signature | 64 bytes | BIP-341 default sighash width |
| PQ signature and key | Falcon-padded-512 666 / 897, ML-DSA-44 2,420 / 1,312, SLH-DSA-SHA2-128s 7,856 / 32 | [`measurements/liboqs.json`](../measurements/liboqs.json), liboqs 0.16.0 |
| P2MR leaf and control block | 1-byte leaf (lower bound; BIP-360 defines no PQ opcode), 33-byte depth-1 control block | BIP-360 at the commit pinned in `sources/registry.json` |
| PQSB P2WSH spend witness | 4,147-byte stack | mainnet tx `9e663c2…` in [`measurements/hashlock_mainnet.json`](../measurements/hashlock_mainnet.json): weight 4,477 = 82 × 4 + 2 + 4,147 |
| QSB bare lock and spend | 9,923-byte scriptPubKey; 1,168-byte scriptSig | mainnet funding and spend transactions in the same file |
| Block weight, standard tx weight | 4,000,000 WU minus a 568 WU minimal coinbase = 3,999,432 WU; 400,000 WU | vendored Bitcoin Core v32.1 headers |

Scenario inputs, labeled in every table: fee rates 1, 5, 10, 50 and 100 sat/vB; block shares of 100, 50, 25 and 10%;
batching; and 600 seconds per block (the protocol target, not a measured interval).

## Arithmetic

A transaction with `n` identical inputs and one output of `L` bytes:

```
input bytes   = 36 (outpoint) + cs(scriptSig) + scriptSig + 4 (sequence)
base bytes    = 4 + cs(n) + n * input + 1 + (8 + cs(L) + L) + 4
witness bytes = 2 + n * stack            (0 when no input has a witness)
stack         = cs(items) + sum(cs(len) + len)
weight        = 4 * base + witness       (BIP-141)
vsize         = ceil(weight / 4)
```

`cs(x)` is the CompactSize length of `x`. The same formula is checked against the repository's serializer in
`tests/test_migration_cost.py`.

Worked rows (72-byte ECDSA signature, 34-byte output):

| Input | Layout | Base | Witness | vB |
| --- | --- | ---: | ---: | ---: |
| P2PK | scriptSig `<sig 72>` = 73 bytes; input 36+1+73+4 = 114 | 167 | 0 | 167 |
| P2PKH | scriptSig `<sig 72><pubkey 33>` = 107 bytes; input 148 | 201 | 0 | 201 |
| P2WPKH | witness 1 + (1+72) + (1+33) = 108 | 94 | 110 | 122 |
| P2TR key path | witness 1 + (1+64) = 66 | 94 | 68 | 111 |

Totals for a population of `N` outputs:

```
one input per tx:  total = N * weight(1)
batched:           k = largest n with weight(n) <= 400,000
                   total = floor(N / k) * weight(k) + weight(N mod k)
blocks at share s  = ceil(total / floor(3,999,432 * s / 100))
days               = blocks * 600 / 86,400
fees (BTC)         = total vsize * rate / 100,000,000
```

Census example: 56,704,950 outputs; P2TR contributes 54,193,784 × 444 WU, P2PK 44,623 × 668 WU and bare multisig
2,466,543 × 672 WU. That is 25,749,365,156 WU, or 6,437,341,289 vB. 25,749,365,156 / 3,999,432 = 6,438.3, so 6,439
full blocks, 44.7 days. At 25% of each block it is 25,754 blocks (178.8 days). At 10 sat/vB the fees are
64,373,412,890 sats = 643.73 BTC, 0.0332% of the 1,936,176.95 BTC moved.

## What is a measurement and what is a scenario

- Measured: output counts and values (census or sample, as labeled), signature and key lengths, the hash-lock
  transactions, the consensus limits.
- Derived exactly from those: every byte, weight, vsize, block and fee figure.
- Scenarios: fee rates, block share, batching and the 600-second block interval. None is a forecast.
- Not modeled: reused P2SH and P2WSH (their scripts are unknown until spent), owners who never move, fee-market
  feedback, and the distribution of value within an output type (only totals are in the snapshot).

## Reproduce

```bash
make ecdsa-len        # measurements/ecdsa_der_lengths.json (deterministic)
make migration-cost   # reports/migration_cost.{md,json}
python -m pytest -q tests/test_migration_cost.py
scripts/repro.sh      # includes both as exact items
```
