"""CVE ID and year arguments must be validated as whole strings."""

from unittest import mock

import click
import pytest
from click.testing import CliRunner

from cvelib.cli import cli, validate_cve, validate_year


@pytest.mark.parametrize(
    "value",
    (
        "CVE-1999-0001",
        "CVE-2024-1234",
        "CVE-2024-1234567890",
    ),
)
def test_validate_cve_accepts_well_formed_ids(value):
    assert validate_cve(None, None, value) == value


@pytest.mark.parametrize(
    "value",
    (
        "CVE-2024-1234x",
        "CVE-2024-1234/extra",
        "CVE-2024-1234\n",
        "xCVE-2024-1234",
    ),
)
def test_validate_cve_rejects_trailing_or_leading_characters(value):
    with pytest.raises(click.BadParameter):
        validate_cve(None, None, value)


@pytest.mark.parametrize("value", ("1999", "2024", "2099"))
def test_validate_year_accepts_four_digits(value):
    assert validate_year(None, None, value) == value


@pytest.mark.parametrize("value", ("2024\n", "2024x", "x2024", "024"))
def test_validate_year_rejects_trailing_or_leading_characters(value):
    with pytest.raises(click.BadParameter):
        validate_year(None, None, value)


@mock.patch("cvelib.cli.CveApi.show_cve_id")
def test_cli_rejects_malformed_cve_id_before_api_call(show_cve_id):
    show_cve_id.return_value = {
        "cve_id": "CVE-2024-1234x",
        "state": "PUBLISHED",
        "owning_cna": "acme",
    }
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "-o",
            "test_org",
            "-u",
            "test_user",
            "-a",
            "test_api_key",
            "show",
            "CVE-2024-1234x",
        ],
    )
    assert result.exit_code == 2
    assert "invalid CVE ID" in result.output
    show_cve_id.assert_not_called()
