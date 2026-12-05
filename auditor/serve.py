"""Local dashboard. The what-if panel calls the closed form that tests check against Z3."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

from auditor.consensus.weight import build_model
from auditor.formal.closed_form import verdict
from auditor.formal.z3model import CASES, Scenario
from auditor.util import ROOT

WEB = Path(__file__).resolve().parent / "web" / "index.html"
LIBOQS = ROOT / "measurements" / "liboqs.json"
SCHNORR = ROOT / "measurements" / "schnorr.json"
STARK = ROOT / "measurements" / "stark.json"
EXPOSURE = ROOT / "measurements" / "exposure.json"
Z3_PATH = ROOT / "report" / "z3-results.json"
SCORECARD = ROOT / "report" / "SCORECARD.md"


class WhatIf(BaseModel):
    T_q: int = Field(ge=0, le=10**12)
    M_min: int = Field(ge=0, le=10**9)
    M_max: int = Field(ge=0, le=10**9)
    B_min: int = Field(ge=1, le=10**12)
    B_max: int = Field(ge=1, le=10**12)
    k: int = Field(ge=0, le=10**6)
    R_max: int = Field(ge=0, le=10**6)
    exposure_age: int = Field(ge=0, le=10**12)
    freeze_at: int | None = None
    fee_sat_per_vb: int = Field(ge=0, le=10**9)


def _read(path: Path):
    if not path.is_file():
        return None
    if path.suffix == ".md":
        return path.read_text(encoding="utf-8")
    return json.loads(path.read_text(encoding="utf-8"))


def create_app() -> FastAPI:
    app = FastAPI(title="pq-witness")

    @app.get("/")
    def index():
        return FileResponse(WEB)

    @app.get("/api/scorecard", response_class=PlainTextResponse)
    def scorecard():
        text = _read(SCORECARD)
        return text or "report/SCORECARD.md is missing. Run auditor report."

    @app.get("/api/exposure")
    def exposure():
        return _read(EXPOSURE) or {"status": "not_measured"}

    @app.get("/api/z3")
    def z3():
        return _read(Z3_PATH) or {"results": []}

    @app.get("/api/schemes")
    def schemes():
        if not (LIBOQS.is_file() and SCHNORR.is_file() and STARK.is_file()):
            return []
        model = build_model(LIBOQS, SCHNORR, STARK)
        rows = []
        for row in model["rows"]:
            econ = row.get("conditional_economics") or {}
            rows.append(
                {
                    "id": row["id"],
                    "vsize": econ.get("tx_vsize"),
                    "current_txs_per_block": (row.get("current_rules") or {}).get("txs_per_block"),
                    "verify_ns": (row.get("verify") or {}).get("verify_ns_median"),
                    "proof_size_bytes": row.get("proof_size_bytes"),
                    "n_signatures": row.get("n_signatures"),
                }
            )
        return rows

    @app.post("/api/whatif")
    def whatif(body: WhatIf):
        scenario = Scenario(
            name="what-if",
            T_q=body.T_q,
            M_min=body.M_min,
            M_max=body.M_max,
            B_min=body.B_min,
            B_max=body.B_max,
            k=body.k,
            R_max=body.R_max,
            exposure_age=body.exposure_age,
            freeze_at=body.freeze_at,
        )
        rows = []
        for case_id, proposal, coin_class, kind in CASES:
            if kind in ("naked_exposed_freeze", "frozen_owner") and scenario.freeze_at is None:
                continue
            rows.append(
                {
                    "case": case_id,
                    "proposal": proposal,
                    "coin_class": coin_class,
                    "verdict": verdict(kind, scenario),
                }
            )
        fees = []
        if LIBOQS.is_file() and SCHNORR.is_file() and STARK.is_file():
            model = build_model(LIBOQS, SCHNORR, STARK)
            for row in model["rows"]:
                econ = row.get("conditional_economics")
                if not econ:
                    continue
                fees.append(
                    {
                        "id": row["id"],
                        "vsize": econ["tx_vsize"],
                        "fee_sat": econ["tx_vsize"] * body.fee_sat_per_vb,
                        "conditional": True,
                    }
                )
        migration = []
        exposure = _read(EXPOSURE)
        if exposure and exposure.get("exposed_outputs") is not None and LIBOQS.is_file() and SCHNORR.is_file() and STARK.is_file():
            from auditor.migration import build_migration

            table = build_migration(exposure, model, rates=(body.fee_sat_per_vb,))
            for row in table["rows"]:
                for pop_name, plans in row["plans"].items():
                    for batch_name, fills in plans.items():
                        for fill, plan in fills.items():
                            migration.append(
                                {
                                    "id": row["id"],
                                    "population": pop_name,
                                    "batch": batch_name,
                                    "fill_percent": int(fill),
                                    "blocks": plan.get("blocks"),
                                    "days_at_600s_target": plan.get("days_at_600s_target"),
                                    "fee_sat": (plan.get("fees_sat") or {}).get(str(body.fee_sat_per_vb)),
                                    "inputs_per_tx": plan.get("inputs_per_tx"),
                                    "one_input_vsize": plan.get("one_input_vsize"),
                                    "current_rules_txs_per_block": row.get("current_rules_txs_per_block"),
                                }
                            )
        return {"scenario": scenario.as_dict(), "verdicts": rows, "fees": fees, "migration": migration, "migration_assumptions": "Days use the 600-second protocol target. Fees are total vsize times the typed sat/vB rate. PQ rows with current_rules_txs_per_block 0 need a consensus change before those blocks can be mined."}

    @app.get("/api/migration")
    def migration():
        exposure = _read(EXPOSURE)
        if not exposure or exposure.get("exposed_outputs") is None:
            return {"status": "not_measured"}
        if not (LIBOQS.is_file() and SCHNORR.is_file() and STARK.is_file()):
            return {"status": "not_measured"}
        from auditor.migration import load_and_build

        return load_and_build()

    return app
