import json
import os
from urllib.parse import parse_qs, urlparse
from uuid import UUID, uuid4

import pytest
import requests
import responses
from pytest_mock import MockerFixture
from requests.exceptions import ConnectionError as RequestsConnectionError

from cycode.cli.cli_types import ScanTypeOption
from cycode.cli.exceptions.custom_exceptions import (
    CycodeError,
    HttpUnauthorizedError,
    RequestConnectionError,
    RequestHttpError,
    RequestTimeoutError,
    SlowUploadConnectionError,
)
from cycode.cli.files_collector.models.in_memory_zip import InMemoryZip
from cycode.cli.models import Document
from cycode.cyclient.scan_client import ScanClient
from tests.conftest import ZIP_CONTENT_PATH
from tests.cyclient.mocked_responses.scan_client import (
    get_detection_rules_url,
    get_scan_aggregation_report_url,
    get_scan_aggregation_report_url_response,
    get_scan_details_response,
    get_scan_details_url,
    get_zipped_file_scan_async_response,
    get_zipped_file_scan_async_url,
)


def zip_scan_resources(scan_type: ScanTypeOption, scan_client: ScanClient) -> tuple[str, InMemoryZip]:
    url = get_zipped_file_scan_async_url(scan_type, scan_client)
    zip_file = get_test_zip_file(scan_type)

    return url, zip_file


def get_test_zip_file(scan_type: ScanTypeOption) -> InMemoryZip:
    # TODO(MarshalX): refactor scan_disk_files in code_scanner.py to reuse method here instead of this
    test_documents: list[Document] = []
    for root, _, files in os.walk(ZIP_CONTENT_PATH):
        for name in files:
            path = os.path.join(root, name)
            with open(path, encoding='UTF-8') as f:
                test_documents.append(Document(path, f.read(), is_git_diff_format=False))

    from cycode.cli.files_collector.zip_documents import zip_documents

    return zip_documents(scan_type, test_documents)


@pytest.mark.parametrize('scan_type', list(ScanTypeOption))
@responses.activate
def test_zipped_file_scan_async(
    scan_type: ScanTypeOption, scan_client: ScanClient, api_token_response: responses.Response
) -> None:
    """Test the zipped_file_scan_async method for the async flow."""
    url, zip_file = zip_scan_resources(scan_type, scan_client)
    expected_scan_id = uuid4()

    responses.add(api_token_response)  # mock token based client
    responses.add(get_zipped_file_scan_async_response(url, expected_scan_id))

    scan_initialization_response = scan_client.zipped_file_scan_async(zip_file, scan_type, scan_parameters={})
    assert scan_initialization_response.scan_id == str(expected_scan_id)


@pytest.mark.parametrize('scan_type', list(ScanTypeOption))
@responses.activate
def test_get_scan_report_url(
    scan_type: ScanTypeOption, scan_client: ScanClient, api_token_response: responses.Response
) -> None:
    """Test getting the scan report URL for the async flow."""
    scan_id = uuid4()
    url = get_scan_aggregation_report_url(scan_id, scan_client, scan_type)

    responses.add(api_token_response)  # mock token based client
    responses.add(get_scan_aggregation_report_url_response(url, scan_id))

    scan_report_url_response = scan_client.get_scan_aggregation_report_url(str(scan_id), scan_type)
    assert scan_report_url_response.report_url == f'https://app.domain/cli-logs-aggregation/{scan_id}'


@pytest.mark.parametrize('scan_type', list(ScanTypeOption))
@responses.activate
def test_zipped_file_scan_async_unauthorized_error(
    scan_type: ScanTypeOption, scan_client: ScanClient, api_token_response: responses.Response
) -> None:
    """Test handling of unauthorized errors in the async flow."""
    url, zip_file = zip_scan_resources(scan_type, scan_client)

    responses.add(api_token_response)  # mock token based client
    responses.add(method=responses.POST, url=url, status=401, body='Unauthorized')

    with pytest.raises(HttpUnauthorizedError) as e_info:
        scan_client.zipped_file_scan_async(zip_file=zip_file, scan_type=scan_type, scan_parameters={})

    assert e_info.value.status_code == 401


@pytest.mark.parametrize('scan_type', list(ScanTypeOption))
@responses.activate
def test_zipped_file_scan_async_bad_request_error(
    scan_type: ScanTypeOption, scan_client: ScanClient, api_token_response: responses.Response
) -> None:
    """Test handling of bad request errors in the async flow."""
    url, zip_file = zip_scan_resources(scan_type, scan_client)

    expected_status_code = 400
    expected_response_text = 'Bad Request'

    responses.add(api_token_response)  # mock token based client
    responses.add(method=responses.POST, url=url, status=expected_status_code, body=expected_response_text)

    with pytest.raises(CycodeError) as e_info:
        scan_client.zipped_file_scan_async(zip_file=zip_file, scan_type=scan_type, scan_parameters={})

    assert e_info.value.status_code == expected_status_code
    assert e_info.value.error_message == expected_response_text


@pytest.mark.parametrize('scan_type', list(ScanTypeOption))
@responses.activate
def test_zipped_file_scan_async_timeout_error(
    scan_type: ScanTypeOption, scan_client: ScanClient, api_token_response: responses.Response
) -> None:
    """Test handling of timeout errors in the async flow."""
    url, zip_file = zip_scan_resources(scan_type, scan_client)

    timeout_error = requests.exceptions.Timeout('Connection timed out')

    responses.add(api_token_response)  # mock token based client
    responses.add(method=responses.POST, url=url, body=timeout_error)

    with pytest.raises(RequestTimeoutError):
        scan_client.zipped_file_scan_async(zip_file=zip_file, scan_type=scan_type, scan_parameters={})


@pytest.mark.parametrize('scan_type', list(ScanTypeOption))
@responses.activate
def test_zipped_file_scan_async_connection_error(
    scan_type: ScanTypeOption, scan_client: ScanClient, api_token_response: responses.Response
) -> None:
    """Test handling of connection errors in the async flow."""
    url, zip_file = zip_scan_resources(scan_type, scan_client)

    # Create a connection error response
    connection_error = RequestsConnectionError('Connection refused')

    responses.add(api_token_response)  # mock token based client
    responses.add(method=responses.POST, url=url, body=connection_error)

    with pytest.raises(RequestConnectionError):
        scan_client.zipped_file_scan_async(zip_file=zip_file, scan_type=scan_type, scan_parameters={})


@pytest.mark.parametrize('scan_type', list(ScanTypeOption))
@responses.activate
def test_get_scan_details(
    scan_type: ScanTypeOption, scan_client: ScanClient, api_token_response: responses.Response
) -> None:
    """Test getting scan details in the async flow."""
    scan_id = uuid4()
    url = get_scan_details_url(scan_type, scan_id, scan_client)

    responses.add(api_token_response)  # mock token based client
    responses.add(get_scan_details_response(url, scan_id))

    scan_details_response = scan_client.get_scan_details(scan_type, str(scan_id))
    assert scan_details_response.id == str(scan_id)
    assert scan_details_response.scan_status == 'Completed'


@responses.activate
def test_get_detection_rules_splits_ids_into_small_requests(
    scan_client: ScanClient, api_token_response: responses.Response
) -> None:
    requested_ids_per_call: list[list[str]] = []

    def detection_rules_callback(request: requests.PreparedRequest) -> tuple[int, dict, str]:
        ids = parse_qs(urlparse(request.url).query)['ids']
        requested_ids_per_call.append(ids)
        rules = [{'detection_rule_id': rule_id, 'classification_data': []} for rule_id in ids]
        return 200, {}, json.dumps(rules)

    responses.add(api_token_response)  # mock token based client
    responses.add_callback(responses.GET, get_detection_rules_url(scan_client), callback=detection_rules_callback)

    detection_rule_ids = [str(uuid4()) for _ in range(120)]
    detection_rules = scan_client.get_detection_rules(detection_rule_ids)

    assert max(len(ids) for ids in requested_ids_per_call) <= 50
    assert sorted(rule.detection_rule_id for rule in detection_rules) == sorted(detection_rule_ids)


@pytest.mark.parametrize('scan_type', list(ScanTypeOption))
def test_zipped_file_scan_async_slow_upload_error(
    scan_type: ScanTypeOption, scan_client: ScanClient, mocker: MockerFixture
) -> None:
    """Test that a connection failure mid-transfer raises SlowUploadConnectionError."""
    zip_file = get_test_zip_file(scan_type)

    def _partial_upload_then_fail(**kwargs) -> None:
        # Read only a small portion of the body to simulate a partial upload
        data = kwargs.get('data')
        if data is not None:
            data.read(10)
        raise requests.exceptions.ChunkedEncodingError('Connection broken mid-transfer')

    mocker.patch('cycode.cyclient.cycode_client_base._get_request_function', return_value=_partial_upload_then_fail)
    mocker.patch.object(
        scan_client.scan_cycode_client,
        'get_request_headers',
        return_value={'Authorization': 'Bearer test'},
    )

    with pytest.raises(SlowUploadConnectionError):
        scan_client.zipped_file_scan_async(zip_file=zip_file, scan_type=scan_type, scan_parameters={})


def _ai_remediation_url(scan_client: ScanClient, detection_id: UUID) -> str:
    path = scan_client.get_ai_remediation_path(detection_id.hex)
    return f'{scan_client.scan_cycode_client.api_url}/{path}'


@responses.activate
@pytest.mark.parametrize('fix', [False, True])
def test_get_ai_remediation_uses_post_with_body(
    fix: bool, scan_client: ScanClient, api_token_response: responses.Response
) -> None:
    detection_id = uuid4()
    url = _ai_remediation_url(scan_client, detection_id)

    responses.add(api_token_response)
    responses.add(responses.POST, url, body='  remediation  ', status=200)

    assert scan_client.get_ai_remediation(detection_id, fix=fix) == 'remediation'

    request = responses.calls[-1].request
    assert request.method == 'POST'
    params = json.loads(request.body)['resolving_parameters']
    assert params['get_diff'] is True
    assert ('remediation_action' in params) is (not fix)


@responses.activate
@pytest.mark.parametrize('status', [404, 405])
def test_get_ai_remediation_falls_back_to_get_when_post_unsupported(
    status: int, scan_client: ScanClient, api_token_response: responses.Response
) -> None:
    detection_id = uuid4()
    url = _ai_remediation_url(scan_client, detection_id)

    responses.add(api_token_response)
    responses.add(responses.POST, url, status=status, body='nope')
    responses.add(responses.GET, url, body='legacy', status=200)

    assert scan_client.get_ai_remediation(detection_id) == 'legacy'
    assert responses.calls[-1].request.method == 'GET'
    assert json.loads(responses.calls[-1].request.body)['resolving_parameters']['remediation_action']


@responses.activate
def test_get_ai_remediation_does_not_fall_back_on_other_errors(
    scan_client: ScanClient, api_token_response: responses.Response
) -> None:
    detection_id = uuid4()
    url = _ai_remediation_url(scan_client, detection_id)

    responses.add(api_token_response)
    responses.add(responses.POST, url, status=500, body='boom')

    with pytest.raises(RequestHttpError):
        scan_client.get_ai_remediation(detection_id)
    assert all(c.request.method != 'GET' for c in responses.calls)
