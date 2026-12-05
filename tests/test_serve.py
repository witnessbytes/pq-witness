from fastapi.testclient import TestClient

from auditor.serve import create_app


def test_whatif_flips_with_t_q_and_prices_a_measured_vsize():
    client = TestClient(create_app())
    low = client.post(
        "/api/whatif",
        json={
            "T_q": 599,
            "M_min": 0,
            "M_max": 0,
            "B_min": 600,
            "B_max": 600,
            "k": 6,
            "R_max": 6,
            "exposure_age": 0,
            "freeze_at": None,
            "fee_sat_per_vb": 10,
        },
    )
    high = client.post(
        "/api/whatif",
        json={
            "T_q": 600,
            "M_min": 0,
            "M_max": 0,
            "B_min": 600,
            "B_max": 600,
            "k": 6,
            "R_max": 6,
            "exposure_age": 0,
            "freeze_at": None,
            "fee_sat_per_vb": 10,
        },
    )
    assert low.status_code == 200 and high.status_code == 200
    def one(payload, case):
        return next(row["verdict"] for row in payload["verdicts"] if row["case"] == case)

    assert one(low.json(), "commit-reveal-unexposed") == "attack"
    assert one(high.json(), "commit-reveal-unexposed") == "no_attack"
    fees = {row["id"]: row for row in low.json()["fees"]}
    assert fees["ml-dsa-44"]["fee_sat"] == fees["ml-dsa-44"]["vsize"] * 10
    moved = [row for row in low.json()["migration"] if row["id"] == "falcon-padded-512" and row["population"] == "exposed_snapshot" and row["batch"] == "one_in" and row["fill_percent"] == 100]
    assert moved[0]["fee_sat"] % 10 == 0
    assert moved[0]["blocks"] > 0
    assert moved[0]["one_input_vsize"] > 0
    exposure = client.get("/api/exposure")
    assert exposure.status_code == 200
    table = client.get("/api/migration").json()
    assert any(row["id"] == "slh-dsa-sha2-128s" for row in table["rows"])
