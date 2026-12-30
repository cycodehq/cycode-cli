import json
from pathlib import Path
from urllib.parse import quote

import click
import pytest
import requests
import responses
from click.testing import Result
from typer.testing import CliRunner

from cycode.cli.app import app
from cycode.cyclient import cycode_client_base
from cycode.cyclient.client_creator import create_import_sbom_client
from cycode.cyclient.import_sbom_client import ImportSbomClient, ImportSbomParameters
from tests.conftest import _CLIENT_ID, _CLIENT_SECRET, CLI_ENV_VARS

_SBOM_ID = 'team/my sbom [v1]? 100%::7c9e6679-7425-40de-944b-e07fc1f90ae7'
_NEW_SBOM_ID = 'team/my sbom [v1]? 100%::16fd2706-8baf-433b-82eb-8c7fada847da'
_SBOM_CONTENT = '{"sbom": "content"}'


@pytest.fixture
def client() -> ImportSbomClient:
    return create_import_sbom_client(_CLIENT_ID, _CLIENT_SECRET, False)


@pytest.fixture
def sbom_file(tmp_path: Path) -> Path:
    path = tmp_path / 'sbom.json'
    path.write_text(_SBOM_CONTENT)
    return path


@pytest.fixture
def import_url(client: ImportSbomClient) -> str:
    return f'{client.client.api_url}/v4/sbom/import'


@pytest.fixture
def replace_url(import_url: str) -> str:
    return f'{import_url}/{quote(_SBOM_ID, safe="")}/replace'


def _run_import(path: Path, output: str = 'text') -> Result:
    args = ['--output', output, 'import', 'sbom', '--name', 'n', '--vendor', 'v', str(path)]
    return CliRunner().invoke(app, args, env=CLI_ENV_VARS)


def _run_replace(path: Path, *options: str, output: str = 'text', sbom_id: str = _SBOM_ID) -> Result:
    args = ['--output', output, 'import', 'sbom', '--id', sbom_id, *options, str(path)]
    return CliRunner().invoke(app, args, env=CLI_ENV_VARS)


@responses.activate
def test_import_prints_id(api_token_response: responses.Response, import_url: str, sbom_file: Path) -> None:
    responses.add(api_token_response)
    responses.add(responses.POST, import_url, json={'id': _SBOM_ID}, status=201)

    result = _run_import(sbom_file)

    assert result.exit_code == 0
    assert f'- id: {_SBOM_ID}\n' in result.output


@responses.activate
def test_import_json_output(api_token_response: responses.Response, import_url: str, sbom_file: Path) -> None:
    responses.add(api_token_response)
    responses.add(responses.POST, import_url, json={'id': _SBOM_ID}, status=201)

    result = _run_import(sbom_file, output='json')

    assert json.loads(result.output) == {
        'result': True,
        'message': 'SBOM imported successfully',
        'data': {'id': _SBOM_ID},
    }


@responses.activate
def test_import_succeeds_when_server_returns_no_id(
    api_token_response: responses.Response, import_url: str, sbom_file: Path
) -> None:
    responses.add(api_token_response)
    responses.add(responses.POST, import_url, body='', status=201)

    result = _run_import(sbom_file)

    assert result.exit_code == 0
    assert 'SBOM imported successfully' in result.output
    assert 'id:' not in result.output


@responses.activate
@pytest.mark.parametrize(
    ('body', 'expected'),
    [
        (
            {'title': 'The SBOM could not be imported', 'detail': 'No components', 'code': 'empty_sbom'},
            'No components (code: empty_sbom)',
        ),
        ({'title': 'Validation failed', 'errors': {'Name': ['The Name field is required.']}}, 'Name: The Name field'),
        ('plain text error', 'plain text error'),
    ],
)
def test_import_shows_why_the_sbom_was_rejected(
    api_token_response: responses.Response, import_url: str, sbom_file: Path, body: dict | str, expected: str
) -> None:
    responses.add(api_token_response)
    responses.add(responses.POST, import_url, body=body if isinstance(body, str) else json.dumps(body), status=400)

    result = _run_import(sbom_file, output='json')
    message = json.loads(result.output)['message']

    assert result.exit_code == 1
    assert expected in message
    assert '{' not in message
    assert 'cycode scan' not in message


@responses.activate
def test_replace_sends_only_the_file_and_prints_new_id(
    api_token_response: responses.Response, replace_url: str, sbom_file: Path
) -> None:
    responses.add(api_token_response)
    responses.add(responses.POST, replace_url, json={'id': _NEW_SBOM_ID}, status=200)

    result = _run_replace(sbom_file)

    assert result.exit_code == 0
    assert f'- id: {_NEW_SBOM_ID}\n' in result.output
    request = responses.calls[-1].request
    assert request.url == replace_url
    assert request.body.count(b'Content-Disposition') == 1
    assert b'name="File"; filename="sbom.json"' in request.body
    assert _SBOM_CONTENT.encode() in request.body


@responses.activate
def test_replace_unknown_id(api_token_response: responses.Response, replace_url: str, sbom_file: Path) -> None:
    responses.add(api_token_response)
    responses.add(responses.POST, replace_url, body='Imported SBOM was not found', status=404)

    result = _run_replace(sbom_file, output='json')

    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error['error'] == 'cycode_error'
    assert 'Imported SBOM was not found' in error['message']


@responses.activate
def test_replace_without_new_id_in_response_is_an_error(
    api_token_response: responses.Response, replace_url: str, sbom_file: Path
) -> None:
    responses.add(api_token_response)
    responses.add(responses.POST, replace_url, body='', status=200)

    result = _run_replace(sbom_file, output='json')

    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error['error'] == 'cycode_error'
    assert 'does not contain the new SBOM ID' in error['message']


def test_replace_rejects_blank_id(sbom_file: Path) -> None:
    result = _run_replace(sbom_file, sbom_id=' ')

    assert result.exit_code == 2
    assert 'cannot be empty' in result.output


@responses.activate
def test_timeout_warns_that_the_import_may_have_finished(
    api_token_response: responses.Response, import_url: str, sbom_file: Path
) -> None:
    responses.add(api_token_response)
    responses.add(responses.POST, import_url, body=requests.exceptions.ReadTimeout())

    result = _run_import(sbom_file, output='json')

    assert result.exit_code == 1
    error = json.loads(result.output)
    assert error['error'] == 'timeout_error'
    assert 'may still have imported' in error['message']


@responses.activate
def test_failed_uploads_are_sent_once(
    api_token_response: responses.Response,
    client: ImportSbomClient,
    import_url: str,
    replace_url: str,
    sbom_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Retries are off under pytest, so turn them on to see that uploads opt out.
    monkeypatch.setattr(cycode_client_base, '_should_retry_exception', lambda _: True)
    responses.add(api_token_response)
    responses.add(responses.POST, import_url, status=503)
    responses.add(responses.POST, replace_url, status=503)

    with pytest.raises(cycode_client_base.RequestHttpError):
        client.request_sbom_import_execution(ImportSbomParameters('n', 'v', 'Low', None, None), sbom_file)
    with pytest.raises(cycode_client_base.RequestHttpError):
        client.request_sbom_replace_execution(_SBOM_ID, sbom_file)

    assert responses.assert_call_count(import_url, 1)
    assert responses.assert_call_count(replace_url, 1)


@responses.activate
def test_file_is_sent_again_after_token_refresh(
    api_token_response: responses.Response, client: ImportSbomClient, replace_url: str, sbom_file: Path
) -> None:
    from cycode.cyclient.base_token_auth_client import _NGINX_PLAIN_ERRORS

    responses.add(api_token_response)
    responses.add(responses.POST, replace_url, body=_NGINX_PLAIN_ERRORS[0], status=200)
    responses.add(responses.POST, replace_url, json={'id': _NEW_SBOM_ID}, status=200)

    assert client.request_sbom_replace_execution(_SBOM_ID, sbom_file) == _NEW_SBOM_ID
    assert _SBOM_CONTENT.encode() in responses.calls[-1].request.body


@responses.activate
def test_import_leaves_the_default_business_impact_to_the_server(
    api_token_response: responses.Response, import_url: str, sbom_file: Path
) -> None:
    responses.add(api_token_response)
    responses.add(responses.POST, import_url, json={'id': _SBOM_ID}, status=201)

    _run_import(sbom_file)

    assert b'name="Name"' in responses.calls[-1].request.body
    assert b'BusinessImpact' not in responses.calls[-1].request.body


@pytest.mark.parametrize(('options', 'missing'), [(['--vendor', 'v'], '--name'), (['--name', 'n'], '--vendor')])
def test_import_without_id_requires_name_and_vendor(sbom_file: Path, options: list[str], missing: str) -> None:
    result = CliRunner().invoke(app, ['import', 'sbom', *options, str(sbom_file)], env=CLI_ENV_VARS)

    assert result.exit_code == 2
    # GitHub Actions forces colors, which split the option name
    assert f"Missing option '{missing}'" in click.unstyle(result.output)


@responses.activate
def test_replace_ignores_other_options_with_a_warning(
    api_token_response: responses.Response, replace_url: str, sbom_file: Path
) -> None:
    responses.add(api_token_response)
    responses.add(responses.POST, replace_url, json={'id': _NEW_SBOM_ID}, status=200)

    # The owner lookup is not mocked, so the command fails if it looks the owner up.
    result = _run_replace(sbom_file, '--name', 'n', '--owner', 'a@b.c', '--business-impact', 'High', output='json')

    assert result.exit_code == 0
    assert json.loads(result.stdout)['data'] == {'id': _NEW_SBOM_ID}
    assert '--name, --owner, --business-impact ignored' in result.stderr
    assert '--vendor' not in result.stderr
    assert responses.calls[-1].request.body.count(b'Content-Disposition') == 1


@responses.activate
def test_replace_without_other_options_does_not_warn(
    api_token_response: responses.Response, replace_url: str, sbom_file: Path
) -> None:
    responses.add(api_token_response)
    responses.add(responses.POST, replace_url, json={'id': _NEW_SBOM_ID}, status=200)

    assert 'Warning' not in _run_replace(sbom_file).stderr
