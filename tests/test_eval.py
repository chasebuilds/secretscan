from secretscan.evaluate import best_threshold, evaluate


def test_validators_beat_naive_on_held_out_seed():
    full, naive = evaluate((7,)), evaluate((7,), naive=True)
    assert full.overall.precision > 0.8 > 0.3 > naive.overall.precision
    assert full.overall.recall > 0.95


def test_best_threshold_prefers_f1_then_stricter():
    assert best_threshold([(0.8, 0.5, 0.5), (0.82, 0.5, 0.5), (0.9, 0.9, 0.1)]) == 0.82
