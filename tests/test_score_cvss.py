import pytest

from exposureintel.score import best_cvss, v3_base_score


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_known_scores(vector, expected):
    assert v3_base_score(vector) == pytest.approx(expected)


@pytest.mark.parametrize(
    "vector",
    [
        "",
        "not a vector",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # missing availability
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # invalid value
        "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # repeated metric
    ],
)
def test_unreadable_vectors_return_none(vector):
    assert v3_base_score(vector) is None


def test_temporal_metrics_are_ignored():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C"
    assert v3_base_score(vector) == pytest.approx(9.8)


def test_best_cvss_prefers_computed_v3():
    vectors = (("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),)
    score, source = best_cvss(vectors, "LOW")
    assert score == pytest.approx(9.8)
    assert "3.1" in source


def test_best_cvss_falls_back_to_label_for_v4():
    vectors = (("CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),)
    score, source = best_cvss(vectors, "high")
    assert score == pytest.approx(8.0)
    assert "label" in source


def test_best_cvss_with_nothing():
    assert best_cvss((), None) == (None, "no severity data")
    assert best_cvss((), "NOT-A-LABEL")[0] is None


def test_best_cvss_takes_the_highest_v3_vector():
    vectors = (
        ("CVSS_V3", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),  # 5.9
        ("CVSS_V3", "not a vector"),
        ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),  # 9.8
    )
    assert best_cvss(vectors, None)[0] == pytest.approx(9.8)
