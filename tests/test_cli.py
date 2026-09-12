from __future__ import annotations

import argparse

import pytest

from vuln_harness.cli import _severity_filter_type
from vuln_harness.models import Severity


@pytest.mark.parametrize("value", ["all", "ALL", "", "  "])
def test_severity_filter_all_and_empty_mean_no_filtering(value):
    assert _severity_filter_type(value) is None


@pytest.mark.parametrize(
    "value, expected",
    [
        ("critical", {Severity.critical}),
        ("critical,high", {Severity.critical, Severity.high}),
        ("Critical, High", {Severity.critical, Severity.high}),
        ("low", {Severity.low}),
    ],
)
def test_severity_filter_parses_combinations_case_insensitively(value, expected):
    assert _severity_filter_type(value) == frozenset(expected)


def test_severity_filter_rejects_unknown_severity():
    with pytest.raises(argparse.ArgumentTypeError):
        _severity_filter_type("urgent")


def test_severity_filter_rejects_garbage_after_valid_token():
    with pytest.raises(argparse.ArgumentTypeError):
        _severity_filter_type("high,urgent")
