from unittest.mock import MagicMock

import pytest

from cycode.cli.apps.ai_guardrails.scan.payload import AIHookPayload
from cycode.cli.apps.ai_guardrails.scan.types import AiHookEventType, AIHookOutcome, BlockReason, GuardrailFinding
from cycode.cyclient.ai_security_manager_client import AISecurityManagerClient
from cycode.cyclient.models import McpServerAuthorizationStatus, McpServerStatus

_MISSING = object()


def _build_client() -> tuple[AISecurityManagerClient, MagicMock]:
    http_client = MagicMock()
    service_config = MagicMock()
    service_config.get_service_name.return_value = None

    return AISecurityManagerClient(http_client, service_config), http_client


def _posted_body(http_client: MagicMock) -> dict:
    return http_client.post.call_args.kwargs['body']


def test_create_event_reports_the_payload_hook_event_id_as_the_event_id() -> None:
    """The CLI owns the id so the guardrail detection, reported separately, can name this exact event."""
    client, http_client = _build_client()
    payload = AIHookPayload(event_name='Prompt', conversation_id='conv-1', generation_id='gen-1')

    client.create_event(payload, AiHookEventType.PROMPT, AIHookOutcome.ALLOWED)

    assert _posted_body(http_client)['id'] == payload.hook_event_id


def test_create_event_reports_a_distinct_id_per_hook_event() -> None:
    client, http_client = _build_client()
    conversation_id = 'conv-1'
    # Two hooks of the same prompt: the generation id is shared, the hook event id must not be
    first = AIHookPayload(event_name='Prompt', conversation_id=conversation_id, generation_id='gen-1')
    second = AIHookPayload(event_name='FileRead', conversation_id=conversation_id, generation_id='gen-1')

    client.create_event(first, AiHookEventType.PROMPT, AIHookOutcome.ALLOWED)
    client.create_event(second, AiHookEventType.FILE_READ, AIHookOutcome.ALLOWED)

    reported_ids = [call.kwargs['body']['id'] for call in http_client.post.call_args_list]
    assert reported_ids == [first.hook_event_id, second.hook_event_id]
    assert len(set(reported_ids)) == 2


def test_create_event_reports_the_model_of_that_event() -> None:
    """A model switch starts no new conversation, so the conversation's model goes stale."""
    client, http_client = _build_client()
    conversation_id = 'conv-1'
    # The same conversation before and after the user switched models.
    first = AIHookPayload(event_name='Prompt', conversation_id=conversation_id, model='grok-4.6')
    second = AIHookPayload(event_name='Prompt', conversation_id=conversation_id, model='gpt-5.6-sol')

    client.create_event(first, AiHookEventType.PROMPT, AIHookOutcome.ALLOWED)
    client.create_event(second, AiHookEventType.PROMPT, AIHookOutcome.ALLOWED)

    reported_models = [call.kwargs['body']['model'] for call in http_client.post.call_args_list]
    assert reported_models == ['grok-4.6', 'gpt-5.6-sol']


def test_create_event_without_a_model_reports_none() -> None:
    """Not every IDE dialect resolves a model (e.g. a Claude Code transcript with no assistant turn yet)."""
    client, http_client = _build_client()

    client.create_event(
        AIHookPayload(event_name='Prompt', conversation_id='conv-1'), AiHookEventType.PROMPT, AIHookOutcome.ALLOWED
    )

    assert _posted_body(http_client)['model'] is None


def test_create_event_without_a_conversation_posts_nothing() -> None:
    client, http_client = _build_client()

    client.create_event(AIHookPayload(event_name='Prompt'), AiHookEventType.PROMPT, AIHookOutcome.ALLOWED)

    http_client.post.assert_not_called()


def test_create_event_without_findings_keeps_the_body_as_before() -> None:
    client, http_client = _build_client()

    client.create_event(
        AIHookPayload(event_name='Prompt', conversation_id='conv-1'), AiHookEventType.PROMPT, AIHookOutcome.ALLOWED
    )

    assert 'findings' not in _posted_body(http_client)


def test_create_event_reports_one_finding() -> None:
    client, http_client = _build_client()

    client.create_event(
        AIHookPayload(event_name='Prompt', conversation_id='conv-1'),
        AiHookEventType.PROMPT,
        AIHookOutcome.BLOCKED,
        scan_id='scan-1',
        block_reason=BlockReason.SECRETS_IN_PROMPT,
        findings=[GuardrailFinding(BlockReason.SECRETS_IN_PROMPT, AIHookOutcome.BLOCKED, 'scan-1')],
    )

    body = _posted_body(http_client)
    assert body['findings'] == [{'guardrail': 'secrets_in_prompt', 'outcome': 'blocked', 'cli_scan_id': 'scan-1'}]
    assert (body['outcome'], body['block_reason'], body['cli_scan_id']) == ('blocked', 'secrets_in_prompt', 'scan-1')


def test_create_event_reports_two_findings_and_leaves_out_an_absent_scan_id() -> None:
    client, http_client = _build_client()

    client.create_event(
        AIHookPayload(event_name='FileRead', conversation_id='conv-1'),
        AiHookEventType.FILE_READ,
        AIHookOutcome.BLOCKED,
        scan_id='scan-1',
        block_reason=BlockReason.SECRETS_IN_FILE,
        file_path='/repo/.env',
        findings=[
            GuardrailFinding(BlockReason.SENSITIVE_PATH, AIHookOutcome.WARNED),
            GuardrailFinding(BlockReason.SECRETS_IN_FILE, AIHookOutcome.BLOCKED, 'scan-1'),
        ],
    )

    body = _posted_body(http_client)
    assert body['findings'] == [
        {'guardrail': 'sensitive_path', 'outcome': 'warned'},
        {'guardrail': 'secrets_in_file', 'outcome': 'blocked', 'cli_scan_id': 'scan-1'},
    ]
    assert (body['outcome'], body['block_reason'], body['cli_scan_id']) == ('blocked', 'secrets_in_file', 'scan-1')


def test_create_conversation_reports_the_serial_number() -> None:
    client, http_client = _build_client()

    client.create_conversation(AIHookPayload(event_name='Prompt', conversation_id='conv-1'), serial_number='C02ABC')

    assert _posted_body(http_client)['serial_number'] == 'C02ABC'


@pytest.mark.parametrize('serial_number', [None, ''])
def test_create_conversation_leaves_out_an_unknown_serial_number(serial_number: str | None) -> None:
    client, http_client = _build_client()

    client.create_conversation(
        AIHookPayload(event_name='Prompt', conversation_id='conv-1'), serial_number=serial_number
    )

    assert 'serial_number' not in _posted_body(http_client)


def test_report_session_context_returns_the_mcp_server_statuses() -> None:
    client, http_client = _build_client()
    http_client.post.return_value.json.return_value = {
        'mcp_servers': [
            {'alias': 'github', 'normalized_id': 'pkg:gh', 'status': 'Unauthorized', 'unknown_field': 1},
            {'alias': 'notion', 'normalized_id': 'pkg:notion', 'status': 'SomethingNew'},
        ],
        'unknown_field': 1,
    }

    response = client.report_session_context(hostname='host')

    assert response is not None
    assert response.mcp_servers == [
        McpServerStatus('github', 'pkg:gh', McpServerAuthorizationStatus.UNAUTHORIZED),
        McpServerStatus('notion', 'pkg:notion', McpServerAuthorizationStatus.UNREVIEWED),
    ]
    assert http_client.post.call_args.args[0] == 'v4/ai-security/interactions/session-context'


@pytest.mark.parametrize(
    ('flag', 'expected'),
    [
        (True, True),
        (False, False),
        (None, False),
        ('true', False),
        (_MISSING, False),
    ],
)
def test_report_session_context_returns_the_strict_mode_flag(flag: object, expected: bool) -> None:
    client, http_client = _build_client()
    body: dict = {'mcp_servers': [{'alias': 'github', 'normalized_id': 'pkg:gh', 'status': 'Unauthorized'}]}
    if flag is not _MISSING:
        body['should_treat_unreviewed_as_unauthorized'] = flag
    http_client.post.return_value.json.return_value = body

    response = client.report_session_context(hostname='host')

    assert response is not None
    assert response.mcp_servers == [McpServerStatus('github', 'pkg:gh', McpServerAuthorizationStatus.UNAUTHORIZED)]
    assert response.should_treat_unreviewed_as_unauthorized is expected


def test_report_session_context_failure_returns_none() -> None:
    client, http_client = _build_client()
    http_client.post.side_effect = RuntimeError('boom')

    assert client.report_session_context(hostname='host') is None


@pytest.mark.parametrize(
    'body', [{}, [], {'mcp_servers': {'github': 'Unauthorized'}}, {'mcp_servers': ['github']}, ValueError('not json')]
)
def test_report_session_context_malformed_response_has_no_statuses(body: object) -> None:
    client, http_client = _build_client()
    if isinstance(body, Exception):
        http_client.post.return_value.json.side_effect = body
    else:
        http_client.post.return_value.json.return_value = body

    response = client.report_session_context(hostname='host')

    assert response is not None
    assert response.mcp_servers is None
