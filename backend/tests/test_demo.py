from __future__ import annotations


def test_demo_endpoint_exposes_all_phase0_scenarios(client):
    response = client.get("/api/demo/datasets")

    assert response.status_code == 200
    datasets = response.json()
    assert {dataset["dataset_id"] for dataset in datasets} == {
        "ssh_brute_force",
        "password_spraying",
        "impossible_travel",
        "suspicious_privilege_change",
        "malware_execution",
    }
    ssh_dataset = next(dataset for dataset in datasets if dataset["dataset_id"] == "ssh_brute_force")
    assert ssh_dataset["event_count"] == 8
    assert ssh_dataset["expected_rule_id"] == "ssh_bruteforce_v1"
    assert ssh_dataset["risk_score_target"] == 94
