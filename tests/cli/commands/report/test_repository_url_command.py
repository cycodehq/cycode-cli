from unittest.mock import MagicMock, patch

import pytest
import typer

from cycode.cli.apps.report.sbom.repository_url.repository_url_command import repository_url_command

_MODULE = 'cycode.cli.apps.report.sbom.repository_url.repository_url_command'


@pytest.mark.parametrize('request_error', [None, Exception('failed')])
def test_credentials_are_sent_neither_in_request_nor_in_feedback(request_error: Exception | None) -> None:
    client = MagicMock()
    client.request_sbom_report_execution.side_effect = request_error

    with (
        patch(f'{_MODULE}.get_report_cycode_client', return_value=client),
        patch(f'{_MODULE}.create_sbom_report'),
        patch(f'{_MODULE}.handle_report_exception'),
        patch(f'{_MODULE}.send_report_feedback') as send_report_feedback,
    ):
        repository_url_command(MagicMock(), 'https://user:TOKEN@github.com/user/repo.git')

    expected = 'https://github.com/user/repo.git'
    assert client.request_sbom_report_execution.call_args.kwargs['repository_url'] == expected
    send_report_feedback.assert_called_once()
    assert send_report_feedback.call_args.kwargs['repository_uri'] == expected


def test_malformed_url_is_rejected() -> None:
    with patch(f'{_MODULE}.get_report_cycode_client') as get_client, pytest.raises(typer.BadParameter) as error:
        repository_url_command(MagicMock(), 'https://user:TOKEN@github.com:bad/user/repo.git')

    get_client.assert_not_called()
    assert 'TOKEN' not in str(error.value)
