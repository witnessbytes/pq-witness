"""Fixed wording for the Lamport+ proxy.

`measurements/stark.json` records a Winterfell proof that 16 Lamport+
one-time signatures verify. Lamport+ is a hash-based one-time signature. It
is not SLH-DSA (FIPS 205), and the proof is not an SLH-DSA STARK. Every
number derived from that proof (proof size, prove time, verify time) is a
proxy estimate for an SLH-DSA STARK. None of it is an SLH-DSA measurement.

Anything that prints or stores a figure from the proxy imports these strings
so the wording stays the same in the CLI, the scorecard, and the JSON files.
"""

from __future__ import annotations

PROXY_NAME = "Lamport+ hash-based proxy"

PROXY_LABEL = (
    "PROXY: this is a Lamport+ hash-based proxy, NOT an SLH-DSA STARK. "
    "Numbers derived from it are proxy estimates, not SLH-DSA measurements."
)

PROXY_SHORT = "Lamport+ proxy, NOT an SLH-DSA STARK; proxy estimates"

# Status string written to measurements/stark.json. The tool run happened and
# its printed values are real, but they describe the proxy statement only.
PROXY_STATUS = "proxy_measured"


def label_fields() -> dict:
    """Fields merged into every JSON payload that carries proxy numbers."""
    return {
        "label": PROXY_LABEL,
        "proxy": True,
        "proxy_for": "SLH-DSA (FIPS 205) STARK verifier proof",
        "is_slh_dsa_stark": False,
        "numbers_are": "proxy estimates",
    }
