from sentinel.sim import generate


def test_generator_is_deterministic():
    a, b = generate(7), generate(7)
    assert a["events"].equals(b["events"])


def test_ten_alerts_with_expected_rules(lake):
    rules = lake.query("SELECT rule_id, COUNT(*) n FROM alerts GROUP BY 1").set_index("rule_id").n.to_dict()
    assert rules == {"R-001": 1, "R-002": 1, "R-003": 2, "R-004": 2, "R-005": 1, "R-006": 1, "R-007": 1, "R-008": 1}


def test_truth_covers_every_alert(lake):
    truth = lake.query("SELECT * FROM truth")
    assert len(truth) == 10 and set(truth.verdict) == {"true_positive", "false_positive"}
