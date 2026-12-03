"""Tests for AI guardrails handlers."""

import os
import sys
import threading
import time
from multiprocessing import synchronize
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import typer

from cycode.cli.apps.ai_guardrails.consts import GuardrailsMode
from cycode.cli.apps.ai_guardrails.ides.base import DecisionAction, HookDecision
from cycode.cli.apps.ai_guardrails.scan.handlers import (
    ScanOutcome,
    _perform_scan,
    _scan_path_for_secrets,
    _scan_text_for_secrets,
    build_ai_guardrails_scan_parameters,
    get_effective_mode,
    handle_before_mcp_execution,
    handle_before_read_file,
    handle_before_submit_prompt,
)
from cycode.cli.apps.ai_guardrails.scan.mcp_server_status import McpServerStatuses
from cycode.cli.apps.ai_guardrails.scan.payload import AIHookPayload
from cycode.cli.apps.ai_guardrails.scan.prompt_images import PromptImage
from cycode.cli.apps.ai_guardrails.scan.types import AiHookEventType, AIHookOutcome, BlockReason, GuardrailFinding
from cycode.cli.apps.ai_guardrails.scan.utils import MAX_VIOLATION_DETAIL_LINES, build_violation_summary
from cycode.cli.models import Document, DocumentDetections, LocalScanResult
from cycode.cyclient.models import Detection, McpServerAuthorizationStatus, McpServerStatus


@pytest.fixture
def mock_ctx() -> MagicMock:
    """Create a mock Typer context."""
    ctx = MagicMock(spec=typer.Context)
    ctx.obj = {
        'ai_security_client': MagicMock(),
        'scan_type': 'secret',
    }
    return ctx


@pytest.fixture
def mock_payload() -> AIHookPayload:
    """Create a mock AIHookPayload."""
    return AIHookPayload(
        event_name='Prompt',
        conversation_id='test-conv-id',
        generation_id='test-gen-id',
        ide_user_email='test@example.com',
        model='gpt-4',
        ide_provider='cursor',
        ide_version='1.0.0',
        prompt='Test prompt',
    )


@pytest.fixture
def default_policy() -> dict[str, Any]:
    """Create a default policy dict."""
    return {
        'mode': 'block',
        'fail_open': True,
        'secrets': {'max_bytes': 200000},
        'prompt': {'action': 'block'},
        'file_read': {'action': 'block', 'scan_content': True, 'deny_globs': []},
        'mcp': {'action': 'block'},
    }


# Tests for handle_before_submit_prompt


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
def test_handle_before_submit_prompt_no_secrets(
    mock_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict[str, Any]
) -> None:
    """Test that prompt with no secrets is allowed."""
    mock_scan.return_value = ScanOutcome(scan_id='scan-id-123')

    result = handle_before_submit_prompt(mock_ctx, mock_payload, default_policy)

    assert result == HookDecision.allow(AiHookEventType.PROMPT)
    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    mock_ctx.obj['ai_security_client'].create_conversation.assert_not_called()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.ALLOWED
    assert call_args.kwargs['scan_id'] == 'scan-id-123'
    assert call_args.kwargs['block_reason'] is None
    assert call_args.kwargs['findings'] == []


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
def test_handle_before_submit_prompt_with_secrets_blocked(
    mock_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict[str, Any]
) -> None:
    """Test that prompt with secrets is blocked."""
    mock_scan.return_value = ScanOutcome('Found 1 secret: API key', 'scan-id-456', GuardrailsMode.BLOCK, ('sha-aaa',))

    with patch.object(sys, 'argv', ['/opt/cycode/bin/cycode']):
        result = handle_before_submit_prompt(mock_ctx, mock_payload, default_policy)

    assert result.action == DecisionAction.DENY
    assert result.event_type == AiHookEventType.PROMPT
    assert 'Found 1 secret: API key' in result.user_message
    # The agent never saw the prompt, so the developer gets a complete command (running binary, real sha) to pass on
    assert 'Ask your code agent to run `/opt/cycode/bin/cycode ignore --by-sha sha-aaa`' in result.user_message
    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.BLOCKED
    assert call_args.kwargs['block_reason'] == BlockReason.SECRETS_IN_PROMPT
    assert call_args.kwargs['scan_id'] == 'scan-id-456'
    assert call_args.kwargs['findings'] == [
        GuardrailFinding(BlockReason.SECRETS_IN_PROMPT, AIHookOutcome.BLOCKED, 'scan-id-456')
    ]

    # Several secrets: one command per finding, in the listed order
    mock_scan.return_value = ScanOutcome('Found 2 secrets', 'scan-id-457', GuardrailsMode.BLOCK, ('sha-aaa', 'sha-bbb'))
    with patch.object(sys, 'argv', ['/opt/cycode/bin/cycode']):
        result = handle_before_submit_prompt(mock_ctx, mock_payload, default_policy)

    assert 'Remove the secrets and resend.' in result.user_message
    assert result.user_message.endswith(
        'then resend:\n'
        '  `/opt/cycode/bin/cycode ignore --by-sha sha-aaa`\n'
        '  `/opt/cycode/bin/cycode ignore --by-sha sha-bbb`'
    )


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
def test_handle_before_submit_prompt_with_secrets_warned(
    mock_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict[str, Any]
) -> None:
    """Test that prompt with secrets under a Report verdict is allowed."""
    default_policy['prompt']['action'] = 'warn'
    mock_scan.return_value = ScanOutcome('Found 1 secret: API key', 'scan-id-789', GuardrailsMode.REPORT)

    result = handle_before_submit_prompt(mock_ctx, mock_payload, default_policy)

    assert result == HookDecision.allow(AiHookEventType.PROMPT)
    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.WARNED
    assert call_args.kwargs['block_reason'] == BlockReason.SECRETS_IN_PROMPT
    assert call_args.kwargs['findings'] == [
        GuardrailFinding(BlockReason.SECRETS_IN_PROMPT, AIHookOutcome.WARNED, 'scan-id-789')
    ]


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
def test_handle_before_submit_prompt_scan_failure_fail_open(
    mock_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict[str, Any]
) -> None:
    """Test that scan failure with fail_open=True allows the prompt."""
    mock_scan.side_effect = RuntimeError('Scan failed')
    default_policy['fail_open'] = True

    with pytest.raises(RuntimeError):
        handle_before_submit_prompt(mock_ctx, mock_payload, default_policy)

    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.ALLOWED
    assert call_args.kwargs['block_reason'] == BlockReason.SCAN_FAILURE


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
def test_handle_before_submit_prompt_scan_failure_fail_closed(
    mock_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict[str, Any]
) -> None:
    """Test that scan failure with fail_open=False blocks the prompt."""
    mock_scan.side_effect = RuntimeError('Scan failed')
    default_policy['fail_open'] = False

    with pytest.raises(RuntimeError):
        handle_before_submit_prompt(mock_ctx, mock_payload, default_policy)

    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.BLOCKED
    assert call_args.kwargs['block_reason'] == BlockReason.SCAN_FAILURE


# Tests for handle_before_read_file


@patch('cycode.cli.apps.ai_guardrails.scan.handlers.is_denied_path')
def test_handle_before_read_file_sensitive_path(
    mock_is_denied: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """Test that sensitive path is blocked."""
    mock_is_denied.return_value = True
    payload = AIHookPayload(
        event_name='FileRead',
        ide_provider='cursor',
        file_path='/path/to/.env',
    )

    result = handle_before_read_file(mock_ctx, payload, default_policy)

    assert result.action == DecisionAction.DENY
    assert result.event_type == AiHookEventType.FILE_READ
    assert '.env' in result.user_message
    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.BLOCKED
    assert call_args.kwargs['block_reason'] == BlockReason.SENSITIVE_PATH
    assert call_args.kwargs['file_path'] == '/path/to/.env'

    # The path guardrail has its own action: content scan in block mode must not make a
    # report-mode path match block.
    mock_ctx.obj['ai_security_client'].create_event.reset_mock()
    default_policy['file_read']['path_action'] = 'warn'
    default_policy['file_read']['scan_content'] = False

    result = handle_before_read_file(mock_ctx, payload, default_policy)

    assert result.action == DecisionAction.ASK
    assert mock_ctx.obj['ai_security_client'].create_event.call_args.args[2] == AIHookOutcome.WARNED


@patch('cycode.cli.apps.ai_guardrails.scan.handlers.is_denied_path')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_path_for_secrets')
def test_handle_before_read_file_no_secrets(
    mock_scan: MagicMock, mock_is_denied: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """Test that file with no secrets is allowed."""
    mock_is_denied.return_value = False
    mock_scan.return_value = ScanOutcome(scan_id='scan-id-123')
    payload = AIHookPayload(
        event_name='FileRead',
        ide_provider='cursor',
        file_path='/path/to/file.txt',
    )

    result = handle_before_read_file(mock_ctx, payload, default_policy)

    assert result == HookDecision.allow(AiHookEventType.FILE_READ)
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.ALLOWED
    assert call_args.kwargs['file_path'] == '/path/to/file.txt'


@patch('cycode.cli.apps.ai_guardrails.scan.handlers.is_denied_path')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_path_for_secrets')
def test_handle_before_read_file_with_secrets(
    mock_scan: MagicMock, mock_is_denied: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """Test that file with secrets is blocked, and merely reported when the verdict says so."""
    mock_is_denied.return_value = False
    mock_scan.return_value = ScanOutcome(
        'Found 1 secret: password', 'scan-id-456', GuardrailsMode.BLOCK, ('sha-aaa', 'sha-bbb')
    )
    payload = AIHookPayload(
        event_name='FileRead',
        ide_provider='cursor',
        file_path='/path/to/file.txt',
    )

    with patch.object(sys, 'argv', ['/opt/cycode/bin/cycode']):
        result = handle_before_read_file(mock_ctx, payload, default_policy)

    assert result.action == DecisionAction.DENY
    assert result.event_type == AiHookEventType.FILE_READ
    assert 'Found 1 secret: password' in result.user_message
    # The agent may ignore a finding, but only on the developer's confirmation
    assert 'Only for a finding the user confirms is a false positive' in result.agent_message
    assert '\n  `/opt/cycode/bin/cycode ignore --by-sha sha-aaa`' in result.agent_message
    assert '\n  `/opt/cycode/bin/cycode ignore --by-sha sha-bbb`' in result.agent_message
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.BLOCKED
    assert call_args.kwargs['block_reason'] == BlockReason.SECRETS_IN_FILE
    assert call_args.kwargs['file_path'] == '/path/to/file.txt'

    # A block-mode path guardrail must not make a Report verdict block; the developer is asked instead
    default_policy['file_read']['path_action'] = 'block'
    mock_scan.return_value = ScanOutcome('Found 1 secret: password', 'scan-id-456', GuardrailsMode.REPORT)

    result = handle_before_read_file(mock_ctx, payload, default_policy)

    assert result.action == DecisionAction.ASK
    assert 'Found 1 secret: password' in result.user_message
    assert mock_ctx.obj['ai_security_client'].create_event.call_args.args[2] == AIHookOutcome.WARNED


@patch('cycode.cli.apps.ai_guardrails.scan.handlers.is_denied_path')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_path_for_secrets')
def test_handle_before_read_file_scan_disabled(
    mock_scan: MagicMock, mock_is_denied: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """Test that file is allowed when content scanning is disabled."""
    mock_is_denied.return_value = False
    default_policy['file_read']['scan_content'] = False
    payload = AIHookPayload(
        event_name='FileRead',
        ide_provider='cursor',
        file_path='/path/to/file.txt',
    )

    result = handle_before_read_file(mock_ctx, payload, default_policy)

    assert result == HookDecision.allow(AiHookEventType.FILE_READ)
    mock_scan.assert_not_called()


@patch('cycode.cli.apps.ai_guardrails.scan.handlers.is_denied_path')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_path_for_secrets')
def test_handle_before_read_file_sensitive_path_warn_mode_scans_content(
    mock_scan: MagicMock, mock_is_denied: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """Test that sensitive path in warn mode still scans file content and reports one event."""
    mock_is_denied.return_value = True
    mock_scan.return_value = ScanOutcome(scan_id='scan-id-123')
    default_policy['file_read']['path_action'] = 'warn'
    payload = AIHookPayload(
        event_name='FileRead',
        ide_provider='cursor',
        file_path='/path/to/.env',
    )

    result = handle_before_read_file(mock_ctx, payload, default_policy)

    mock_scan.assert_called_once()
    assert result.action == DecisionAction.ASK
    assert result.event_type == AiHookEventType.FILE_READ
    assert '.env' in result.user_message

    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.WARNED
    assert call_args.kwargs['block_reason'] == BlockReason.SENSITIVE_PATH
    assert call_args.kwargs['scan_id'] == 'scan-id-123'
    assert call_args.kwargs['findings'] == [GuardrailFinding(BlockReason.SENSITIVE_PATH, AIHookOutcome.WARNED)]


@patch('cycode.cli.apps.ai_guardrails.scan.handlers.is_denied_path')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_path_for_secrets')
def test_handle_before_read_file_sensitive_path_warn_mode_with_secrets(
    mock_scan: MagicMock, mock_is_denied: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """Test that a sensitive path with a secret in it, both in warn mode, is one event with two findings."""
    mock_is_denied.return_value = True
    mock_scan.return_value = ScanOutcome('Found 1 secret: API key', 'scan-id-456', GuardrailsMode.REPORT)
    default_policy['file_read']['path_action'] = 'warn'
    default_policy['file_read']['action'] = 'warn'
    payload = AIHookPayload(
        event_name='FileRead',
        ide_provider='cursor',
        file_path='/path/to/.env',
    )

    result = handle_before_read_file(mock_ctx, payload, default_policy)

    mock_scan.assert_called_once()
    assert result.action == DecisionAction.ASK
    assert result.event_type == AiHookEventType.FILE_READ
    assert '.env' in result.user_message

    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    # Both warned, so the event's own fields describe the first finding
    assert call_args.args[2] == AIHookOutcome.WARNED
    assert call_args.kwargs['block_reason'] == BlockReason.SENSITIVE_PATH
    assert call_args.kwargs['findings'] == [
        GuardrailFinding(BlockReason.SENSITIVE_PATH, AIHookOutcome.WARNED),
        GuardrailFinding(BlockReason.SECRETS_IN_FILE, AIHookOutcome.WARNED, 'scan-id-456'),
    ]


@patch('cycode.cli.apps.ai_guardrails.scan.handlers.is_denied_path')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_path_for_secrets')
def test_handle_before_read_file_sensitive_path_warn_mode_with_blocked_secret(
    mock_scan: MagicMock, mock_is_denied: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """The blocked secret is what the event's own fields describe; the warned path stays a finding."""
    mock_is_denied.return_value = True
    mock_scan.return_value = ScanOutcome('Found 1 secret: API key', 'scan-id-456', GuardrailsMode.BLOCK)
    default_policy['file_read']['path_action'] = 'warn'
    payload = AIHookPayload(event_name='FileRead', ide_provider='cursor', file_path='/path/to/.env')

    result = handle_before_read_file(mock_ctx, payload, default_policy)

    assert result.action == DecisionAction.DENY
    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.BLOCKED
    assert call_args.kwargs['block_reason'] == BlockReason.SECRETS_IN_FILE
    assert call_args.kwargs['scan_id'] == 'scan-id-456'
    assert call_args.kwargs['findings'] == [
        GuardrailFinding(BlockReason.SENSITIVE_PATH, AIHookOutcome.WARNED),
        GuardrailFinding(BlockReason.SECRETS_IN_FILE, AIHookOutcome.BLOCKED, 'scan-id-456'),
    ]


@patch('cycode.cli.apps.ai_guardrails.scan.handlers.is_denied_path')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_path_for_secrets')
def test_handle_before_read_file_sensitive_path_block_mode_does_not_scan(
    mock_scan: MagicMock, mock_is_denied: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """A blocked path is not read, so the path is the event's only finding."""
    mock_is_denied.return_value = True
    payload = AIHookPayload(event_name='FileRead', ide_provider='cursor', file_path='/path/to/.env')

    handle_before_read_file(mock_ctx, payload, default_policy)

    mock_scan.assert_not_called()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.kwargs['findings'] == [GuardrailFinding(BlockReason.SENSITIVE_PATH, AIHookOutcome.BLOCKED)]


@patch('cycode.cli.apps.ai_guardrails.scan.handlers.is_denied_path')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_path_for_secrets')
def test_handle_before_read_file_scan_failure_keeps_the_path_finding(
    mock_scan: MagicMock, mock_is_denied: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    mock_is_denied.return_value = True
    mock_scan.side_effect = RuntimeError('Scan failed')
    default_policy['file_read']['path_action'] = 'warn'
    payload = AIHookPayload(event_name='FileRead', ide_provider='cursor', file_path='/path/to/.env')

    with pytest.raises(RuntimeError):
        handle_before_read_file(mock_ctx, payload, default_policy)

    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.ALLOWED
    assert call_args.kwargs['block_reason'] == BlockReason.SCAN_FAILURE
    assert call_args.kwargs['findings'] == [GuardrailFinding(BlockReason.SENSITIVE_PATH, AIHookOutcome.WARNED)]


@patch('cycode.cli.apps.ai_guardrails.scan.handlers.is_denied_path')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_path_for_secrets')
def test_handle_before_read_file_sensitive_path_scan_disabled_warns(
    mock_scan: MagicMock, mock_is_denied: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """Test that sensitive path in warn mode with scan disabled emits a single event."""
    mock_is_denied.return_value = True
    default_policy['file_read']['path_action'] = 'warn'
    default_policy['file_read']['scan_content'] = False
    payload = AIHookPayload(
        event_name='FileRead',
        ide_provider='cursor',
        file_path='/path/to/.env',
    )

    result = handle_before_read_file(mock_ctx, payload, default_policy)

    mock_scan.assert_not_called()
    assert result.action == DecisionAction.ASK
    assert result.event_type == AiHookEventType.FILE_READ
    assert '.env' in result.user_message

    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.WARNED
    assert call_args.kwargs['block_reason'] == BlockReason.SENSITIVE_PATH


def test_scan_path_for_secrets_directory(
    mock_ctx: MagicMock, default_policy: dict[str, Any], mock_payload: AIHookPayload, fs: Any
) -> None:
    """Test that _scan_path_for_secrets returns (None, None) for directories."""
    fs.create_dir('/path/to/some_directory')

    result = _scan_path_for_secrets(mock_ctx, '/path/to/some_directory', default_policy, payload=mock_payload)

    assert result == ScanOutcome()


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._perform_scan')
def test_scan_path_for_secrets_skips_path_configured_in_exclusions(
    mock_perform_scan: MagicMock,
    mock_ctx: MagicMock,
    default_policy: dict[str, Any],
    mock_payload: AIHookPayload,
    fs: Any,
) -> None:
    """Test that a path ignored via `cycode ignore --by-path` is not scanned."""
    # `cycode ignore --by-path` stores absolute paths; on Windows that includes the drive prefix
    excluded_dir = os.path.abspath(os.path.join(os.sep, 'project', 'secrets'))
    file_path = os.path.join(excluded_dir, 'creds.env')
    fs.create_file(file_path, contents='password=hunter2')
    mock_perform_scan.return_value = ScanOutcome('Cycode found 1 violations', 'scan-id-123')

    with patch(
        'cycode.cli.files_collector.file_excluder.configuration_manager.get_exclusions_by_scan_type',
        return_value={'paths': [excluded_dir]},
    ):
        result = _scan_path_for_secrets(mock_ctx, file_path, default_policy, payload=mock_payload)

    assert result == ScanOutcome()
    mock_perform_scan.assert_not_called()


def test_perform_scan_no_violation_when_all_detections_excluded(mock_ctx: MagicMock) -> None:
    """Test that detections filtered out by ignore rules do not produce a violation."""
    local_scan_result = LocalScanResult(
        scan_id='scan-id-123',
        report_url=None,
        document_detections=[],
        issue_detected=False,
        detections_count=1,
        relevant_detections_count=0,
        verdict='Block',
    )
    document = Document(path='prompt-content.txt', content='some content', is_git_diff_format=False)

    with (
        patch(
            'cycode.cli.apps.ai_guardrails.scan.handlers._get_scan_documents_thread_func',
            return_value=lambda batch: ('scan-id-123', None, local_scan_result),
        ),
        patch.object(
            synchronize.SemLock, '__init__', autospec=True, side_effect=synchronize.SemLock.__init__
        ) as mock_semlock_init,
    ):
        scan_outcome = _perform_scan(mock_ctx, [document], {}, timeout_seconds=5.0)

    assert scan_outcome.violation_summary is None
    assert scan_outcome.scan_id == 'scan-id-123'
    assert scan_outcome.verdict == GuardrailsMode.BLOCK
    mock_semlock_init.assert_not_called()


def test_perform_scan_raises_on_timeout_and_on_scan_exception(mock_ctx: MagicMock) -> None:
    document = Document(path='prompt-content.txt', content='some content', is_git_diff_format=False)
    release_hung_scan = threading.Event()

    def hung_scan(_: list[Document]) -> None:
        release_hung_scan.wait()

    def crashing_scan(_: list[Document]) -> None:
        raise ValueError('boom')

    try:
        with (
            patch(
                'cycode.cli.apps.ai_guardrails.scan.handlers._get_scan_documents_thread_func', return_value=hung_scan
            ),
            pytest.raises(RuntimeError, match='Scan timed out'),
        ):
            _perform_scan(mock_ctx, [document], {}, timeout_seconds=0.05)
    finally:
        release_hung_scan.set()

    with (
        patch(
            'cycode.cli.apps.ai_guardrails.scan.handlers._get_scan_documents_thread_func', return_value=crashing_scan
        ),
        pytest.raises(ValueError, match='boom'),
    ):
        _perform_scan(mock_ctx, [document], {}, timeout_seconds=5.0)


def _local_scan_result_with_detections(*shas: str) -> LocalScanResult:
    document = Document(path='prompt-content.txt', content='some content', is_git_diff_format=False)
    detections = [
        Detection(
            detection_type_id='type-id',
            type='GitHub Token',
            message='Hardcoded secret',
            detection_details={'sha512': sha},
            detection_rule_id='rule-id',
            severity='High',
        )
        for sha in shas
    ]
    return LocalScanResult(
        scan_id='scan-id-123',
        report_url=None,
        document_detections=[DocumentDetections(document=document, detections=detections)],
        issue_detected=True,
        detections_count=len(detections),
        relevant_detections_count=len(detections),
    )


def test_violation_summary_lists_one_line_per_distinct_sha() -> None:
    """A blocked developer needs to find the value (line, masked value) and act on it (`cycode ignore --by-sha`)."""
    local_scan_result = _local_scan_result_with_detections('sha-aaa', 'sha-bbb', 'sha-aaa')
    local_scan_result.document_detections[0].document.content = 'first line\ntoken=ghp_abcdefghijklmnop\n'
    local_scan_result.document_detections[0].detections[0].detection_details.update(
        {'line': 1, 'start_position': 17, 'length': 20}
    )

    summary, shas = build_violation_summary([local_scan_result])

    assert 'Cycode found 3 violations' in summary
    assert '  - GitHub Token (line 2): ghp**************nop' in summary
    assert 'ghp_abcdefghijklmnop' not in summary
    # Without position details there is nothing to locate or mask, but the finding is still listed
    assert '  - GitHub Token\n' in summary + '\n'
    # Repeated values collapse to one finding; the hash identifies the value, not the occurrence
    assert shas == ('sha-aaa', 'sha-bbb')


def test_violation_summary_caps_the_detection_lines() -> None:
    """A file full of detections must not turn the hook message into a wall of text."""
    shas = [f'sha-{index}' for index in range(MAX_VIOLATION_DETAIL_LINES + 3)]

    summary, listed_shas = build_violation_summary([_local_scan_result_with_detections(*shas)])

    assert summary.count('  - GitHub Token') == MAX_VIOLATION_DETAIL_LINES
    assert '...and 3 more' in summary
    # Only listed findings get an ignore command
    assert listed_shas == tuple(shas[:MAX_VIOLATION_DETAIL_LINES])


def test_violation_summary_lists_findings_without_a_sha() -> None:
    """Non-secret scan types carry no value hash: the finding is still listed, there is just nothing to ignore by."""
    local_scan_result = _local_scan_result_with_detections('sha-aaa')
    local_scan_result.document_detections[0].detections[0].detection_details = {}

    summary, shas = build_violation_summary([local_scan_result])

    assert 'Cycode found 1 violation:' in summary
    assert '  - GitHub Token' in summary
    assert shas == ()


# Tests for images attached to prompts

_PNG = b'\x89PNG\r\n\x1a\n' + b'\x00\x00\x00\rIHDR'
_JPEG = b'\xff\xd8\xff\xe0' + b'\x00\x10JFIF'


def _scanned_documents(mock_perform_scan: MagicMock) -> list[Document]:
    return mock_perform_scan.call_args.args[1]


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._perform_scan', return_value=ScanOutcome(scan_id='scan-id-1'))
def test_prompt_and_its_images_are_scanned_together(
    mock_perform_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict, fs: Any
) -> None:
    mock_payload.images = [PromptImage('/images/shot.png', _PNG), PromptImage('/images/Screenshot', _JPEG)]

    result = handle_before_submit_prompt(mock_ctx, mock_payload, default_policy)

    assert result == HookDecision.allow(AiHookEventType.PROMPT)
    mock_perform_scan.assert_called_once()
    documents = _scanned_documents(mock_perform_scan)
    # Image entries keep an image extension: the server picks what to read text out of by extension and signature
    assert [document.path for document in documents] == [
        'prompt-content.txt',
        'image-1-shot.png',
        'image-2-Screenshot.jpg',
    ]
    assert documents[0].content == 'Test prompt'
    assert documents[1].content == _PNG
    assert documents[2].content == _JPEG
    assert documents[2].absolute_path == '/images/Screenshot'
    # One scan, one event, labelled as a prompt
    assert mock_perform_scan.call_args.args[2]['metadata']['ai_guardrails']['detection_source'] == 'secrets_in_prompt'
    mock_ctx.obj['ai_security_client'].create_event.assert_called_once()
    assert mock_ctx.obj['ai_security_client'].create_event.call_args.kwargs['scan_id'] == 'scan-id-1'


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._perform_scan', return_value=ScanOutcome(scan_id='scan-id-1'))
def test_prompt_with_only_an_image_is_scanned(
    mock_perform_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict, fs: Any
) -> None:
    mock_payload.prompt = ''
    mock_payload.images = [PromptImage('/images/shot.png', _PNG)]

    handle_before_submit_prompt(mock_ctx, mock_payload, default_policy)

    assert [document.path for document in _scanned_documents(mock_perform_scan)] == ['image-1-shot.png']


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._perform_scan')
def test_prompt_without_text_or_images_is_not_scanned(
    mock_perform_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict, fs: Any
) -> None:
    mock_payload.prompt = ''
    mock_payload.images = []

    result = handle_before_submit_prompt(mock_ctx, mock_payload, default_policy)

    assert result == HookDecision.allow(AiHookEventType.PROMPT)
    mock_perform_scan.assert_not_called()
    assert mock_ctx.obj['ai_security_client'].create_event.call_args.kwargs['scan_id'] is None


def _image_finding_scan(batch: list[Document]) -> tuple[str, None, LocalScanResult]:
    """A server answer with one Block-verdict secret in the prompt text and one in the attached image."""

    def detection(sha: str) -> Detection:
        return Detection(
            detection_type_id='type-id',
            type='GitHub Token',
            message='Hardcoded secret',
            detection_details={'sha512': sha, 'line': 0, 'start_position': 0, 'length': 4},
            detection_rule_id='rule-id',
            severity='High',
        )

    text_document, image_document = batch
    return (
        'scan-id-1',
        None,
        LocalScanResult(
            scan_id='scan-id-1',
            report_url=None,
            document_detections=[
                DocumentDetections(document=text_document, detections=[detection('sha-text')]),
                DocumentDetections(document=image_document, detections=[detection('sha-image')]),
            ],
            issue_detected=True,
            detections_count=2,
            relevant_detections_count=2,
            verdict='Block',
        ),
    )


def test_blocked_prompt_names_the_image_the_secret_is_in(
    mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict, fs: Any
) -> None:
    mock_payload.prompt = 'ghp_ in the text'
    mock_payload.images = [PromptImage('/attachments/uuid-1/diagram.png', _PNG)]

    with patch(
        'cycode.cli.apps.ai_guardrails.scan.handlers._get_scan_documents_thread_func',
        return_value=_image_finding_scan,
    ):
        result = handle_before_submit_prompt(mock_ctx, mock_payload, default_policy)

    assert result.action == DecisionAction.DENY
    assert '  - GitHub Token (line 1): g**_\n' in result.user_message
    # Positions in an image point into text the server read out of it: the developer is told the file instead
    assert '  - GitHub Token in image "diagram.png"\n' in result.user_message
    assert 'ignore --by-sha sha-image' in result.user_message
    assert mock_ctx.obj['ai_security_client'].create_event.call_args.args[2] == AIHookOutcome.BLOCKED


# Tests for image files the agent reads


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._perform_scan', return_value=ScanOutcome(scan_id='scan-id-1'))
def test_file_read_of_an_image_sends_its_bytes(
    mock_perform_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict, fs: Any
) -> None:
    fs.create_file('/project/shot.png', contents=_PNG)

    _scan_path_for_secrets(mock_ctx, '/project/shot.png', default_policy, payload=mock_payload)

    (document,) = _scanned_documents(mock_perform_scan)
    assert document.path == 'shot.png'
    assert document.content == _PNG
    assert document.absolute_path == '/project/shot.png'
    assert mock_perform_scan.call_args.args[2]['metadata']['ai_guardrails']['detection_source'] == 'secrets_in_file'


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._perform_scan', return_value=ScanOutcome(scan_id='scan-id-1'))
def test_file_read_of_an_image_without_its_extension_is_named_with_it(
    mock_perform_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict, fs: Any
) -> None:
    """The server picks the files to scan by extension as well as signature."""
    fs.create_file('/project/Screenshot', contents=_JPEG)

    _scan_path_for_secrets(mock_ctx, '/project/Screenshot', default_policy, payload=mock_payload)

    (document,) = _scanned_documents(mock_perform_scan)
    assert document.path == 'Screenshot.jpg'
    assert document.content == _JPEG


@pytest.mark.parametrize(
    ('file_name', 'contents'),
    [
        ('notes.txt', 'password=hunter2'),
        ('fake.png', 'password=hunter2'),
        ('animation.gif', 'GIF89a password=hunter2'),
    ],
    ids=['text file', 'text file named as an image', 'image format the server is not sent'],
)
@patch('cycode.cli.apps.ai_guardrails.scan.handlers._perform_scan', return_value=ScanOutcome(scan_id='scan-id-1'))
def test_file_read_of_anything_but_a_png_or_jpeg_sends_its_text(
    mock_perform_scan: MagicMock,
    mock_ctx: MagicMock,
    mock_payload: AIHookPayload,
    default_policy: dict,
    fs: Any,
    file_name: str,
    contents: str,
) -> None:
    fs.create_file(f'/project/{file_name}', contents=contents)

    _scan_path_for_secrets(mock_ctx, f'/project/{file_name}', default_policy, payload=mock_payload)

    (document,) = _scanned_documents(mock_perform_scan)
    assert document.path == file_name
    assert document.content == contents


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._perform_scan', return_value=ScanOutcome(scan_id='scan-id-1'))
def test_file_read_of_an_image_over_the_size_limit_sends_its_text(
    mock_perform_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload, default_policy: dict, fs: Any
) -> None:
    fs.create_file('/project/huge.png', contents=_PNG + b'x' * 64)

    with patch('cycode.cli.apps.ai_guardrails.scan.prompt_images.FILE_MAX_SIZE_LIMIT_IN_BYTES', len(_PNG)):
        _scan_path_for_secrets(mock_ctx, '/project/huge.png', default_policy, payload=mock_payload)

    (document,) = _scanned_documents(mock_perform_scan)
    assert document.path == 'huge.png'
    assert isinstance(document.content, str)


def _image_file_finding_scan(batch: list[Document]) -> tuple[str, None, LocalScanResult]:
    """A server answer with one Block-verdict secret in the image file read."""
    (image_document,) = batch
    detection = Detection(
        detection_type_id='type-id',
        type='GitHub Token',
        message='Hardcoded secret',
        detection_details={'sha512': 'sha-image', 'line': 0, 'start_position': 0, 'length': 4},
        detection_rule_id='rule-id',
        severity='High',
    )
    return (
        'scan-id-1',
        None,
        LocalScanResult(
            scan_id='scan-id-1',
            report_url=None,
            document_detections=[DocumentDetections(document=image_document, detections=[detection])],
            issue_detected=True,
            detections_count=1,
            relevant_detections_count=1,
            verdict='Block',
        ),
    )


def test_blocked_file_read_names_the_image_the_secret_is_in(mock_ctx: MagicMock, default_policy: dict, fs: Any) -> None:
    fs.create_file('/project/Screenshot', contents=_PNG)
    payload = AIHookPayload(event_name='FileRead', ide_provider='claude-code', file_path='/project/Screenshot')

    with patch(
        'cycode.cli.apps.ai_guardrails.scan.handlers._get_scan_documents_thread_func',
        return_value=_image_file_finding_scan,
    ):
        result = handle_before_read_file(mock_ctx, payload, default_policy)

    assert result.action == DecisionAction.DENY
    assert result.user_message.startswith('Cycode blocked reading /project/Screenshot because it contains a secret.')
    # Positions in an image point into text the server read out of it: the developer is told the file instead
    assert result.user_message.endswith('\n  - GitHub Token in image "Screenshot"')
    assert 'ignore --by-sha sha-image' in result.agent_message
    assert mock_ctx.obj['ai_security_client'].create_event.call_args.args[2] == AIHookOutcome.BLOCKED


def test_violation_summary_lists_a_value_once_per_document() -> None:
    """The same value in the prompt and in an image is two places to remove it from, but one value to ignore."""
    local_scan_result = _local_scan_result_with_detections('sha-aaa')
    image = Document(path='image-1-shot.png', content=_PNG, absolute_path='/pasted/copilot-image-1.png')
    local_scan_result.document_detections.append(
        DocumentDetections(document=image, detections=local_scan_result.document_detections[0].detections)
    )

    summary, shas = build_violation_summary([local_scan_result])

    assert summary.splitlines()[1:] == ['  - GitHub Token', '  - GitHub Token in image "copilot-image-1.png"']
    assert shas == ('sha-aaa',)


# Tests for handle_before_mcp_execution


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
def test_handle_before_mcp_execution_no_secrets(
    mock_scan: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """Test that MCP execution with no secrets is allowed."""
    mock_scan.return_value = ScanOutcome(scan_id='scan-id-123')
    payload = AIHookPayload(
        event_name='McpExecution',
        ide_provider='cursor',
        mcp_tool_name='test_tool',
        mcp_arguments={'arg1': 'value1'},
    )

    result = handle_before_mcp_execution(mock_ctx, payload, default_policy)

    assert result == HookDecision.allow(AiHookEventType.MCP_EXECUTION)
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.ALLOWED


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
def test_handle_before_mcp_execution_with_secrets_blocked(
    mock_scan: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """Test that MCP execution with secrets is blocked."""
    mock_scan.return_value = ScanOutcome('Found 1 secret: token', 'scan-id-456', GuardrailsMode.BLOCK)
    payload = AIHookPayload(
        event_name='McpExecution',
        ide_provider='cursor',
        mcp_tool_name='test_tool',
        mcp_arguments={'arg1': 'secret_token_12345'},
    )

    result = handle_before_mcp_execution(mock_ctx, payload, default_policy)

    assert result.action == DecisionAction.DENY
    assert result.event_type == AiHookEventType.MCP_EXECUTION
    assert 'Found 1 secret: token' in result.user_message
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.BLOCKED
    assert call_args.kwargs['block_reason'] == BlockReason.SECRETS_IN_MCP_ARGS


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
def test_handle_before_mcp_execution_with_secrets_warned(
    mock_scan: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    """Test that MCP execution with secrets in warn mode asks permission."""
    mock_scan.return_value = ScanOutcome('Found 1 secret: token', 'scan-id-789', GuardrailsMode.REPORT)
    default_policy['mcp']['action'] = 'warn'
    payload = AIHookPayload(
        event_name='McpExecution',
        ide_provider='cursor',
        mcp_tool_name='test_tool',
        mcp_arguments={'arg1': 'secret_token_12345'},
    )

    result = handle_before_mcp_execution(mock_ctx, payload, default_policy)

    assert result.action == DecisionAction.ASK
    assert result.event_type == AiHookEventType.MCP_EXECUTION
    assert 'Found 1 secret: token' in result.user_message
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    assert call_args.args[2] == AIHookOutcome.WARNED


# Tests for the unauthorized MCP server guardrail


def _server_check_policy(default_policy: dict[str, Any], server_action: str = 'block') -> dict[str, Any]:
    default_policy['mcp'].update(check_server=True, server_action=server_action)
    return default_policy


def _mcp_payload(server: str | None = 'github') -> AIHookPayload:
    return AIHookPayload(
        event_name='McpExecution',
        conversation_id='conv-1',
        ide_provider='claude-code',
        mcp_server_name=server,
        mcp_tool_name='create_issue',
        mcp_arguments={'title': 'hello'},
    )


def _cached_statuses(*rows: tuple[str, str], treat_unreviewed: bool = False) -> McpServerStatuses:
    servers = [McpServerStatus(alias=a, status=McpServerAuthorizationStatus.parse(s)) for a, s in rows]
    return McpServerStatuses(servers=servers, fetched_at=time.time(), treat_unreviewed_as_unauthorized=treat_unreviewed)


def _reported_event(mock_ctx: MagicMock) -> tuple[AIHookOutcome, BlockReason | None]:
    call_args = mock_ctx.obj['ai_security_client'].create_event.call_args
    return call_args.args[2], call_args.kwargs['block_reason']


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers.load_mcp_server_statuses')
def test_unauthorized_mcp_server_block_denies_without_scanning(
    mock_statuses: MagicMock, mock_scan: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    mock_statuses.return_value = _cached_statuses(('github', 'Unauthorized'))

    result = handle_before_mcp_execution(mock_ctx, _mcp_payload(), _server_check_policy(default_policy))

    assert result.action == DecisionAction.DENY
    assert result.user_message == (
        "Cycode blocked MCP server 'github': it is not authorized in your organization. "
        'Contact your admin to authorize it.'
    )
    assert "'github'" in result.agent_message
    mock_scan.assert_not_called()
    assert _reported_event(mock_ctx) == (AIHookOutcome.BLOCKED, BlockReason.UNAUTHORIZED_MCP_SERVER)


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers.load_mcp_server_statuses')
def test_unauthorized_mcp_server_report_allows_warns_and_still_scans(
    mock_statuses: MagicMock, mock_scan: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    mock_statuses.return_value = _cached_statuses(('github', 'Unauthorized'))
    mock_scan.return_value = ScanOutcome(scan_id='scan-1')

    result = handle_before_mcp_execution(mock_ctx, _mcp_payload(), _server_check_policy(default_policy, 'warn'))

    assert result == HookDecision.allow(AiHookEventType.MCP_EXECUTION)
    mock_scan.assert_called_once()
    assert _reported_event(mock_ctx) == (AIHookOutcome.WARNED, BlockReason.UNAUTHORIZED_MCP_SERVER)


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers.load_mcp_server_statuses')
def test_unauthorized_mcp_server_report_then_secret_block_takes_over(
    mock_statuses: MagicMock, mock_scan: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    mock_statuses.return_value = _cached_statuses(('github', 'Unauthorized'))
    mock_scan.return_value = ScanOutcome('Found 1 secret: token', 'scan-1', GuardrailsMode.BLOCK)

    result = handle_before_mcp_execution(mock_ctx, _mcp_payload(), _server_check_policy(default_policy, 'warn'))

    assert result.action == DecisionAction.DENY
    assert 'Found 1 secret: token' in result.user_message
    assert _reported_event(mock_ctx) == (AIHookOutcome.BLOCKED, BlockReason.SECRETS_IN_MCP_ARGS)
    assert mock_ctx.obj['ai_security_client'].create_event.call_args.kwargs['findings'] == [
        GuardrailFinding(BlockReason.UNAUTHORIZED_MCP_SERVER, AIHookOutcome.WARNED),
        GuardrailFinding(BlockReason.SECRETS_IN_MCP_ARGS, AIHookOutcome.BLOCKED, 'scan-1'),
    ]


@pytest.mark.parametrize(
    ('rows', 'treat_unreviewed', 'server', 'expected_action'),
    [
        # Default policy: only explicitly Unauthorized servers.
        ((('github', 'Unreviewed'),), False, 'github', DecisionAction.ALLOW),
        ((('github', 'Authorized'),), False, 'github', DecisionAction.ALLOW),
        ((), False, 'github', DecisionAction.ALLOW),
        # Strict: anything not Authorized, a server the platform never saw included.
        ((('github', 'Unreviewed'),), True, 'github', DecisionAction.DENY),
        ((), True, 'github', DecisionAction.DENY),
        ((('github', 'Authorized'),), True, 'github', DecisionAction.ALLOW),
        # One alias, several servers: the most restrictive status wins.
        ((('github', 'Authorized'), ('GitHub', 'Unauthorized')), False, 'github', DecisionAction.DENY),
        # No server name to check: fail open, even in strict mode.
        ((), True, None, DecisionAction.ALLOW),
    ],
)
@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets', return_value=ScanOutcome())
@patch('cycode.cli.apps.ai_guardrails.scan.handlers.load_mcp_server_statuses')
def test_unauthorized_mcp_server_enforcement(
    mock_statuses: MagicMock,
    mock_scan: MagicMock,
    mock_ctx: MagicMock,
    default_policy: dict[str, Any],
    rows: tuple,
    treat_unreviewed: bool,
    server: str | None,
    expected_action: DecisionAction,
) -> None:
    mock_statuses.return_value = _cached_statuses(*rows, treat_unreviewed=treat_unreviewed)
    policy = _server_check_policy(default_policy)

    result = handle_before_mcp_execution(mock_ctx, _mcp_payload(server), policy)

    assert result.action == expected_action


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets', return_value=ScanOutcome())
@patch('cycode.cli.apps.ai_guardrails.scan.handlers.load_mcp_server_statuses', return_value=None)
def test_unauthorized_mcp_server_without_cached_statuses_fails_open(
    mock_statuses: MagicMock, mock_scan: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    policy = _server_check_policy(default_policy)

    result = handle_before_mcp_execution(mock_ctx, _mcp_payload(), policy)

    assert result == HookDecision.allow(AiHookEventType.MCP_EXECUTION)
    assert _reported_event(mock_ctx) == (AIHookOutcome.ALLOWED, None)


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets', return_value=ScanOutcome())
@patch('cycode.cli.apps.ai_guardrails.scan.handlers.load_mcp_server_statuses')
def test_unauthorized_mcp_server_off_never_reads_statuses(
    mock_statuses: MagicMock, mock_scan: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    # The default policy carries no platform overlay: the check is off.
    result = handle_before_mcp_execution(mock_ctx, _mcp_payload(), default_policy)

    assert result == HookDecision.allow(AiHookEventType.MCP_EXECUTION)
    mock_statuses.assert_not_called()


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._scan_text_for_secrets')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers.load_mcp_server_statuses')
def test_args_scan_off_skips_the_scan_when_only_the_server_check_is_on(
    mock_statuses: MagicMock, mock_scan: MagicMock, mock_ctx: MagicMock, default_policy: dict[str, Any]
) -> None:
    mock_statuses.return_value = _cached_statuses(('github', 'Authorized'))
    policy = _server_check_policy(default_policy)
    policy['mcp']['scan_args'] = False

    result = handle_before_mcp_execution(mock_ctx, _mcp_payload(), policy)

    assert result == HookDecision.allow(AiHookEventType.MCP_EXECUTION)
    mock_scan.assert_not_called()
    assert _reported_event(mock_ctx) == (AIHookOutcome.ALLOWED, None)


def test_get_effective_mode_reads_the_guardrails_action() -> None:
    assert get_effective_mode({'action': 'block'}) == GuardrailsMode.BLOCK
    assert get_effective_mode({'action': 'warn'}) == GuardrailsMode.REPORT
    assert get_effective_mode({}) == GuardrailsMode.BLOCK
    # A feature may carry more than one action; the caller picks which cell to read.
    feature = {'action': 'warn', 'path_action': 'block'}
    assert get_effective_mode(feature) == GuardrailsMode.REPORT
    assert get_effective_mode(feature, action_key='path_action') == GuardrailsMode.BLOCK


@patch('cycode.cli.apps.ai_guardrails.scan.handlers.get_serial_number', return_value='SER-123')
@patch('cycode.cli.apps.ai_guardrails.scan.handlers.get_hostname', return_value='test-host')
def test_build_ai_guardrails_scan_parameters(
    mock_hostname: MagicMock, mock_serial: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload
) -> None:
    """The built scan parameters embed the full hook context alongside the standard scan parameters."""
    mock_ctx.info_name = 'ai_guardrails'

    params = build_ai_guardrails_scan_parameters(mock_ctx, None, mock_payload, AiHookEventType.PROMPT)

    assert params['command_type'] == 'ai_guardrails'
    assert params['metadata']['ai_guardrails'] == {
        'ide_provider': 'cursor',
        'detection_source': 'secrets_in_prompt',
        'device_id': 'SER-123',
        'device_hostname': 'test-host',
        'conversation_id': 'test-conv-id',
        'generation_id': 'test-gen-id',
        # The same id the hook event is reported under, so the detection can point at that one event
        'hook_event_id': mock_payload.hook_event_id,
        'ide_user_email': 'test@example.com',
        'mcp_server_name': None,
        'mcp_tool_name': None,
    }


@patch('cycode.cli.apps.ai_guardrails.scan.handlers._perform_scan')
def test_scan_text_for_secrets_injects_ai_guardrails_scan_parameter(
    mock_perform_scan: MagicMock, mock_ctx: MagicMock, mock_payload: AIHookPayload
) -> None:
    """The scan parameters sent to the server include the ai_guardrails context."""
    mock_ctx.obj['progress_bar'] = MagicMock()
    mock_perform_scan.return_value = ScanOutcome(scan_id='scan-id-123')

    _scan_text_for_secrets(
        mock_ctx,
        'some text',
        1000,
        payload=mock_payload,
        event_type=AiHookEventType.PROMPT,
    )

    ai_guardrails = mock_perform_scan.call_args.args[2]['metadata']['ai_guardrails']
    assert ai_guardrails['detection_source'] == 'secrets_in_prompt'
    assert ai_guardrails['conversation_id'] == 'test-conv-id'
    assert ai_guardrails['generation_id'] == 'test-gen-id'
