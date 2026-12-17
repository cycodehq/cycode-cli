"""Tests for AI guardrails scan command."""

import json
import os
import time
from io import StringIO
from unittest.mock import MagicMock

import pytest
from pyfakefs.fake_filesystem import FakeFilesystem
from pytest_mock import MockerFixture
from typer.testing import CliRunner

from cycode.cli.apps.ai_guardrails import app as ai_guardrails_app
from cycode.cli.apps.ai_guardrails.ides._vscode_utils import vscode_user_data_dir
from cycode.cli.apps.ai_guardrails.ides.base import HookDecision
from cycode.cli.apps.ai_guardrails.ides.copilot import Copilot
from cycode.cli.apps.ai_guardrails.scan.guardrail_config import GuardrailConfig
from cycode.cli.apps.ai_guardrails.scan.prompt_images import PromptImage, get_prompt_marks_path
from cycode.cli.apps.ai_guardrails.scan.scan_command import _initialize_clients, scan_command
from cycode.cli.apps.ai_guardrails.scan.types import AiHookEventType
from cycode.cli.exceptions.custom_exceptions import HttpUnauthorizedError
from cycode.cyclient.base_token_auth_client import BaseTokenAuthClient
from tests.cli.commands.ai_guardrails.scan.conftest import platform_config, resolved_guardrails_payload


@pytest.fixture(autouse=True)
def no_guardrail_cache(mocker: MockerFixture) -> None:
    """Keep tests hermetic: never read a real ~/.cycode cache. Tests re-patch with their own config."""
    mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.load_guardrail_config', return_value=None)


@pytest.fixture
def mock_ctx() -> MagicMock:
    """Create a mock typer context."""
    ctx = MagicMock()
    ctx.obj = {}
    return ctx


@pytest.fixture
def mock_scan_command_deps(mocker: MockerFixture) -> dict[str, MagicMock]:
    """Mock scan_command dependencies that should not be called on early exit."""
    return {
        'initialize_clients': mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients'),
        'load_policy': mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.load_policy'),
        'get_handler': mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event'),
    }


def _assert_no_api_calls(mocks: dict[str, MagicMock]) -> None:
    """Assert that no API-related functions were called."""
    mocks['initialize_clients'].assert_not_called()
    mocks['load_policy'].assert_not_called()
    mocks['get_handler'].assert_not_called()


class TestIdeMismatchSkipsProcessing:
    """Tests that verify IDE mismatch causes early exit without API calls."""

    def test_claude_code_payload_with_cursor_ide(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        """Test Claude Code payload is skipped when --ide cursor is specified.

        When Cursor reads Claude Code hooks from ~/.claude/settings.json, it will invoke
        the hook with Claude Code event names. The scan command should skip processing.
        """
        payload = {'hook_event_name': 'UserPromptSubmit', 'session_id': 'session-123', 'prompt': 'test'}
        mocker.patch('sys.stdin', StringIO(json.dumps(payload)))

        scan_command(mock_ctx, ide='cursor')

        _assert_no_api_calls(mock_scan_command_deps)
        response = json.loads(capsys.readouterr().out)
        assert response.get('continue') is True

    def test_cursor_payload_with_claude_code_ide(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        """Test Cursor payload is skipped when --ide claude-code is specified."""
        payload = {'hook_event_name': 'beforeSubmitPrompt', 'conversation_id': 'conv-123', 'prompt': 'test'}
        mocker.patch('sys.stdin', StringIO(json.dumps(payload)))

        scan_command(mock_ctx, ide='claude-code')

        _assert_no_api_calls(mock_scan_command_deps)
        response = json.loads(capsys.readouterr().out)
        assert response == {}  # Claude Code allow_prompt returns empty dict


class TestSyntheticPromptSkipsProcessing:
    """Tests that verify synthetic (harness-generated) prompts cause early exit without API calls."""

    def test_task_notification_prompt_skipped(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        """Fork/subagent completions arrive as synthetic <task-notification> user turns
        that fire UserPromptSubmit in the parent session; they must not be scanned."""
        payload = {
            'hook_event_name': 'UserPromptSubmit',
            'session_id': 'session-123',
            'transcript_path': '/home/user/.claude/projects/transcript.jsonl',
            'prompt': '<task-notification>Task dummy-task-1 completed</task-notification>',
        }
        mocker.patch('sys.stdin', StringIO(json.dumps(payload)))

        scan_command(mock_ctx, ide='claude-code')

        _assert_no_api_calls(mock_scan_command_deps)
        response = json.loads(capsys.readouterr().out)
        assert response == {}  # Claude Code allow_prompt returns empty dict


class TestInvalidPayloadSkipsProcessing:
    """Tests that verify invalid payloads cause early exit without API calls."""

    def test_empty_payload(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        """Test empty payload skips processing."""
        mocker.patch('sys.stdin', StringIO(''))

        scan_command(mock_ctx, ide='cursor')

        mock_scan_command_deps['initialize_clients'].assert_not_called()
        response = json.loads(capsys.readouterr().out)
        assert response.get('continue') is True

    def test_invalid_json_payload(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        """Test invalid JSON skips processing."""
        mocker.patch('sys.stdin', StringIO('not valid json {'))

        scan_command(mock_ctx, ide='cursor')

        mock_scan_command_deps['initialize_clients'].assert_not_called()
        response = json.loads(capsys.readouterr().out)
        assert response.get('continue') is True


class TestMatchingIdeProcessesPayload:
    """Tests that verify matching IDE processes the payload normally."""

    def test_claude_code_payload_with_claude_code_ide(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        """Test Claude Code payload is processed when --ide claude-code is specified."""
        payload = {
            'hook_event_name': 'UserPromptSubmit',
            'session_id': 'session-123',
            'prompt': 'test',
            'transcript_path': '/home/user/.claude/projects/transcript.jsonl',
        }
        mocker.patch('sys.stdin', StringIO(json.dumps(payload)))

        mock_scan_command_deps['load_policy'].return_value = {'fail_open': True}
        mock_handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.PROMPT))
        mock_scan_command_deps['get_handler'].return_value = mock_handler

        scan_command(mock_ctx, ide='claude-code')

        mock_scan_command_deps['initialize_clients'].assert_called_once()
        mock_scan_command_deps['load_policy'].assert_called_once()
        mock_scan_command_deps['get_handler'].assert_called_once()
        mock_handler.assert_called_once()

    def test_empty_workspace_roots_falls_back_to_cwd(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        """Cursor sends workspace_roots=[] when no folder is open - must not crash."""
        payload = {
            'hook_event_name': 'beforeSubmitPrompt',
            'conversation_id': 'conv-123',
            'prompt': 'test',
            'workspace_roots': [],
        }
        mocker.patch('sys.stdin', StringIO(json.dumps(payload)))

        mock_scan_command_deps['load_policy'].return_value = {'fail_open': True}
        mock_handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.PROMPT))
        mock_scan_command_deps['get_handler'].return_value = mock_handler

        scan_command(mock_ctx, ide='cursor')

        mock_scan_command_deps['load_policy'].assert_called_once_with('.')
        mock_handler.assert_called_once()


class TestRejectedCredentials:
    """A prompt is blocked with a message that names where the rejected credentials come from."""

    _PAYLOAD = {  # noqa: RUF012
        'hook_event_name': 'UserPromptSubmit',
        'session_id': 'session-123',
        'prompt': 'test',
        'transcript_path': '/home/user/.claude/projects/transcript.jsonl',
    }

    def _block_reason(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> str:
        mocker.patch('sys.stdin', StringIO(json.dumps(self._PAYLOAD)))
        mock_scan_command_deps['load_policy'].return_value = {'fail_open': True}
        mock_scan_command_deps['initialize_clients'].side_effect = HttpUnauthorizedError(
            'Unauthorized client', MagicMock()
        )

        scan_command(mock_ctx, ide='claude-code')

        mock_scan_command_deps['get_handler'].return_value.assert_not_called()

        response = json.loads(capsys.readouterr().out)
        assert response['decision'] == 'block'
        return response['reason']

    def test_credentials_from_the_file_point_to_cycode_auth(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        monkeypatch.delenv('CYCODE_CLIENT_ID', raising=False)
        monkeypatch.delenv('CYCODE_CLIENT_SECRET', raising=False)

        reason = self._block_reason(mock_ctx, mocker, capsys, mock_scan_command_deps)

        assert 'Please run `cycode auth` to update your credentials.' in reason

    def test_credentials_from_environment_variables_are_named(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        monkeypatch.setenv('CYCODE_CLIENT_ID', 'dummy-client-id')
        monkeypatch.setenv('CYCODE_CLIENT_SECRET', 'dummy-client-secret')

        reason = self._block_reason(mock_ctx, mocker, capsys, mock_scan_command_deps)

        assert 'CYCODE_CLIENT_ID and CYCODE_CLIENT_SECRET environment variables were rejected' in reason
        assert 'take precedence over `cycode auth`' in reason

    def test_credentials_from_options_are_named(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        monkeypatch.delenv('CYCODE_CLIENT_ID', raising=False)
        monkeypatch.delenv('CYCODE_CLIENT_SECRET', raising=False)
        mock_ctx.obj = {'client_id': 'dummy-client-id', 'client_secret': 'dummy-client-secret'}

        reason = self._block_reason(mock_ctx, mocker, capsys, mock_scan_command_deps)

        assert '--client-id and --client-secret options were rejected' in reason

    def test_clients_log_in_before_the_scan(self, mock_ctx: MagicMock, mocker: MockerFixture) -> None:
        """The scan turns its errors into fail-open results, so a rejected login must surface first."""
        token_client = MagicMock(spec=BaseTokenAuthClient)
        token_client.get_access_token.side_effect = HttpUnauthorizedError('Unauthorized client', MagicMock())
        mocker.patch(
            'cycode.cli.apps.ai_guardrails.scan.scan_command.get_scan_cycode_client',
            return_value=MagicMock(scan_cycode_client=token_client),
        )
        get_ai_client = mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_ai_security_manager_client')

        with pytest.raises(HttpUnauthorizedError):
            _initialize_clients(mock_ctx)

        get_ai_client.assert_not_called()


class TestCopilotPayloadRouting:
    """Copilot-specific routing through scan_command."""

    def test_unmatched_tool_allows_without_policy_or_clients(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        """Copilot hooks have no matchers - tools we don't scan must skip fast.

        The handler lookup runs before load_policy/_initialize_clients, so an
        unmatched tool costs neither file I/O nor network setup.
        """
        payload = {
            'timestamp': '2026-07-14T13:33:24.387Z',
            'hook_event_name': 'PreToolUse',
            'session_id': 'session-123',
            'tool_name': 'list_dir',
            'tool_input': {'path': '/Users/user'},
            'tool_use_id': 'call_abc__vscode-1',
        }
        mocker.patch('sys.stdin', StringIO(json.dumps(payload)))
        mock_scan_command_deps['get_handler'].return_value = None

        scan_command(mock_ctx, ide='copilot')

        mock_scan_command_deps['get_handler'].assert_called_once_with('list_dir')
        mock_scan_command_deps['load_policy'].assert_not_called()
        mock_scan_command_deps['initialize_clients'].assert_not_called()
        assert json.loads(capsys.readouterr().out) == {}

    def test_copilot_cli_payload_skipped(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        """Copilot CLI shares the hooks file but speaks camelCase without an event
        name - until its dialect is supported, its events skip fail-open."""
        payload = {
            'sessionId': '826a14c1-cfb5-4946-9618-8b0bb7060466',
            'timestamp': 1784038775604,
            'cwd': '/Users/user',
            'toolName': 'view',
            'toolArgs': '{"path": "/Users/user/file"}',
        }
        mocker.patch('sys.stdin', StringIO(json.dumps(payload)))

        scan_command(mock_ctx, ide='copilot')

        _assert_no_api_calls(mock_scan_command_deps)
        assert json.loads(capsys.readouterr().out) == {}


class TestCodexMcpResponses:
    """Codex PreToolUse responses for MCP calls through scan_command."""

    _PAYLOAD = {  # noqa: RUF012
        'hook_event_name': 'PreToolUse',
        'session_id': 'session-123',
        'turn_id': 'turn-1',
        'tool_name': 'mcp__grafana__query_loki_logs',
        'tool_input': {'logql': '{app="api"}'},
    }

    def test_permitted_mcp_call_returns_empty_response(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        """Older Codex runtimes reject permissionDecision "allow" as unsupported
        and report a failed hook on every MCP call - allow must be empty."""
        mocker.patch('sys.stdin', StringIO(json.dumps(self._PAYLOAD)))
        mock_scan_command_deps['load_policy'].return_value = {'fail_open': True}
        mock_scan_command_deps['get_handler'].return_value = MagicMock(
            return_value=HookDecision.allow(AiHookEventType.MCP_EXECUTION)
        )

        scan_command(mock_ctx, ide='codex')

        assert json.loads(capsys.readouterr().out) == {}

    def test_blocked_mcp_call_returns_deny_with_reason(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_scan_command_deps: dict[str, MagicMock],
    ) -> None:
        mocker.patch('sys.stdin', StringIO(json.dumps(self._PAYLOAD)))
        mock_scan_command_deps['load_policy'].return_value = {'fail_open': True}
        mock_scan_command_deps['get_handler'].return_value = MagicMock(
            return_value=HookDecision.deny(AiHookEventType.MCP_EXECUTION, 'Secret detected in MCP arguments')
        )

        scan_command(mock_ctx, ide='codex')

        assert json.loads(capsys.readouterr().out) == {
            'hookSpecificOutput': {
                'hookEventName': 'PreToolUse',
                'permissionDecision': 'deny',
                'permissionDecisionReason': 'Secret detected in MCP arguments',
            }
        }


class TestSelfDetach:
    """Report-mode scans respawn detached and release the IDE immediately."""

    @pytest.fixture
    def mock_respawn(self, mocker: MockerFixture) -> MagicMock:
        return mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.respawn_detached', return_value=True)

    @pytest.fixture
    def not_detached(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv('_CYCODE_DETACHED', raising=False)

    def _run_prompt_scan(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        config: GuardrailConfig | None,
        policy: dict | None = None,
    ) -> str:
        payload = json.dumps({'hook_event_name': 'beforeSubmitPrompt', 'conversation_id': 'c-1', 'prompt': 'test'})
        mocker.patch('sys.stdin', StringIO(payload))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.load_guardrail_config', return_value=config)
        mocker.patch(
            'cycode.cli.apps.ai_guardrails.scan.scan_command.load_policy',
            return_value=policy if policy is not None else {'fail_open': True},
        )
        scan_command(mock_ctx, ide='cursor')
        return payload

    def test_report_mode_detaches_before_any_client_work(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_respawn: MagicMock,
        not_detached: None,
    ) -> None:
        initialize_clients = mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock()
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)

        payload = self._run_prompt_scan(mock_ctx, mocker, platform_config(prompt='report'))

        # The parent hands the raw payload to the child and exits with no output.
        mock_respawn.assert_called_once_with(payload)
        initialize_clients.assert_not_called()
        handler.assert_not_called()
        assert capsys.readouterr().out == ''

    def test_block_cell_stays_synchronous(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        mock_respawn: MagicMock,
        not_detached: None,
    ) -> None:
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.PROMPT))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)

        self._run_prompt_scan(mock_ctx, mocker, platform_config(prompt='block'))

        mock_respawn.assert_not_called()
        handler.assert_called_once()

    def test_cold_start_without_cache_stays_synchronous(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        mock_respawn: MagicMock,
        not_detached: None,
    ) -> None:
        """No cache means built-in Report defaults, but never a detach on an assumption."""
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.PROMPT))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)
        passed_policies = []
        handler.side_effect = lambda _ctx, _payload, policy: (
            passed_policies.append(policy),
            HookDecision.allow(AiHookEventType.PROMPT),
        )[1]

        self._run_prompt_scan(mock_ctx, mocker, config=None)

        mock_respawn.assert_not_called()
        handler.assert_called_once()
        # Cold-start defaults equal an unconfigured tenant's platform config: Report (warn).
        assert passed_policies[0]['prompt']['action'] == 'warn'

    def test_off_cell_skips_scan_entirely(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        capsys: pytest.CaptureFixture[str],
        mock_respawn: MagicMock,
        not_detached: None,
    ) -> None:
        """Every guardrail for the event Off: allow immediately - no scan, no event, no auth."""
        initialize_clients = mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock()
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)

        self._run_prompt_scan(mock_ctx, mocker, platform_config(prompt='off'))

        mock_respawn.assert_not_called()
        initialize_clients.assert_not_called()
        handler.assert_not_called()
        assert json.loads(capsys.readouterr().out).get('continue') is True

    def test_expired_cache_is_still_applied(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        mock_respawn: MagicMock,
        not_detached: None,
    ) -> None:
        """Scans never fetch: a stale cache is used as-is; session-start refreshes it (TTL-gated)."""
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.PROMPT))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)

        expired = platform_config(prompt='block', fetched_at=time.time() - 10_000)
        self._run_prompt_scan(mock_ctx, mocker, expired)

        mock_respawn.assert_not_called()
        handler.assert_called_once()

    def test_detached_child_never_respawns_again(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        monkeypatch: pytest.MonkeyPatch,
        mock_respawn: MagicMock,
    ) -> None:
        monkeypatch.setenv('_CYCODE_DETACHED', '1')
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.PROMPT))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)

        self._run_prompt_scan(mock_ctx, mocker, platform_config(prompt='report'))

        mock_respawn.assert_not_called()
        handler.assert_called_once()

    def test_fail_closed_policy_stays_synchronous_even_in_report_mode(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        mock_respawn: MagicMock,
        not_detached: None,
    ) -> None:
        """A fail-closed deny on scan failure must reach the IDE - it cannot go to devnull."""
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.PROMPT))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)

        self._run_prompt_scan(mock_ctx, mocker, platform_config(prompt='report'), policy={'fail_open': False})

        mock_respawn.assert_not_called()
        handler.assert_called_once()

    def test_detach_decision_is_per_event(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        mock_respawn: MagicMock,
        not_detached: None,
    ) -> None:
        """Prompt blocks while file-read reports: only the file-read event detaches."""
        config = platform_config(prompt='block', file_read='report', sensitive_path='report')
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.PROMPT))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.load_guardrail_config', return_value=config)
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.load_policy', return_value={'fail_open': True})

        mocker.patch('sys.stdin', StringIO(json.dumps({'hook_event_name': 'beforeSubmitPrompt', 'prompt': 'x'})))
        scan_command(mock_ctx, ide='cursor')
        mock_respawn.assert_not_called()

        read_payload = {'hook_event_name': 'beforeReadFile', 'file_path': '/workspace/app.py'}
        mocker.patch('sys.stdin', StringIO(json.dumps(read_payload)))
        scan_command(mock_ctx, ide='cursor')
        mock_respawn.assert_called_once()

    @pytest.mark.parametrize(
        ('mcp_server', 'expect_detach'),
        [(None, True), ('off', True), ('report', True), ('block', False)],
    )
    def test_unauthorized_mcp_server_block_keeps_the_mcp_event_synchronous(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        mock_respawn: MagicMock,
        not_detached: None,
        mcp_server: str | None,
        expect_detach: bool,
    ) -> None:
        config = platform_config(mcp='report', mcp_server=mcp_server)
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.MCP_EXECUTION))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.load_guardrail_config', return_value=config)
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.load_policy', return_value={'fail_open': True})

        mocker.patch('sys.stdin', StringIO(json.dumps({'hook_event_name': 'beforeMCPExecution', 'tool_name': 't'})))
        scan_command(mock_ctx, ide='cursor')

        assert mock_respawn.called is expect_detach
        assert handler.called is not expect_detach

    def test_mcp_event_runs_when_only_the_server_check_is_on(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        mock_respawn: MagicMock,
        not_detached: None,
    ) -> None:
        config = platform_config(mcp='off', mcp_server='block')
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.MCP_EXECUTION))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.load_guardrail_config', return_value=config)
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.load_policy', return_value={'fail_open': True})

        mocker.patch('sys.stdin', StringIO(json.dumps({'hook_event_name': 'beforeMCPExecution', 'tool_name': 't'})))
        scan_command(mock_ctx, ide='cursor')

        handler.assert_called_once()
        policy = handler.call_args.args[2]
        assert policy['mcp']['scan_args'] is False
        assert policy['mcp']['check_server'] is True
        assert policy['mcp']['server_action'] == 'block'

    def test_failed_respawn_falls_back_to_synchronous_scan(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        mock_respawn: MagicMock,
        not_detached: None,
    ) -> None:
        mock_respawn.return_value = False
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.PROMPT))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)

        self._run_prompt_scan(mock_ctx, mocker, platform_config(prompt='report'))

        mock_respawn.assert_called_once()
        handler.assert_called_once()


def _copilot_config(prompt: str = 'Block') -> GuardrailConfig:
    """A cached platform config whose copilot cells are Block, except the prompt one given."""
    payload = resolved_guardrails_payload()
    for guardrail in payload['guardrails']:
        guardrail['agents']['copilot'] = prompt if guardrail['key'] == 'secrets_in_prompt' else 'Block'
    return GuardrailConfig(payload=payload, fetched_at=time.time())


_PASTED_IMAGE = PromptImage(path='/pasted/copilot-image-1.png', content=b'\x89PNG\r\n\x1a\n' + b'pasted')


class TestPromptImages:
    """Images attached to Copilot prompts: always collected, once, by the process that scans. The server decides
    whether to scan them."""

    _PAYLOAD = {  # noqa: RUF012
        'timestamp': '2026-11-09T10:15:32.000Z',
        'hook_event_name': 'UserPromptSubmit',
        'session_id': 'session-images-1',
        'prompt': 'what does this screenshot say?',
    }

    @pytest.fixture
    def respawn(self, mocker: MockerFixture) -> MagicMock:
        return mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.respawn_detached', return_value=True)

    @pytest.fixture
    def handler(self, mocker: MockerFixture, respawn: MagicMock) -> MagicMock:
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.PROMPT))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event', return_value=handler)
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.load_policy', return_value={'fail_open': True})
        return handler

    @pytest.fixture
    def collect(self, mocker: MockerFixture) -> MagicMock:
        return mocker.patch.object(Copilot, 'collect_prompt_images', return_value=[_PASTED_IMAGE])

    def _run(self, mock_ctx: MagicMock, mocker: MockerFixture, config: GuardrailConfig | None, payload: dict) -> None:
        mocker.patch('sys.stdin', StringIO(json.dumps(payload)))
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command.load_guardrail_config', return_value=config)
        scan_command(mock_ctx, ide='copilot')

    # No cached config (a cold start) falls back to the built-in modes; images are collected either way.
    @pytest.mark.parametrize('config', [None, _copilot_config()])
    def test_images_are_always_collected_for_a_prompt(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        handler: MagicMock,
        collect: MagicMock,
        respawn: MagicMock,
        config: GuardrailConfig | None,
    ) -> None:
        self._run(mock_ctx, mocker, config, self._PAYLOAD)

        respawn.assert_not_called()
        collect.assert_called_once_with(self._PAYLOAD)
        assert handler.call_args.args[1].images == [_PASTED_IMAGE]

    def test_only_prompt_events_collect_images(
        self, mock_ctx: MagicMock, mocker: MockerFixture, handler: MagicMock, collect: MagicMock, fs: FakeFilesystem
    ) -> None:
        fs.create_file('/Users/user/.gitconfig')
        payload = {
            'timestamp': '2026-11-09T10:15:33.000Z',
            'hook_event_name': 'PreToolUse',
            'session_id': 'session-images-1',
            'tool_name': 'read_file',
            'tool_input': {'filePath': '/Users/user/.gitconfig'},
        }

        self._run(mock_ctx, mocker, _copilot_config(), payload)

        collect.assert_not_called()
        handler.assert_called_once()

    def test_failed_collection_still_scans_the_text(
        self, mock_ctx: MagicMock, mocker: MockerFixture, handler: MagicMock, collect: MagicMock
    ) -> None:
        collect.side_effect = RuntimeError('unexpected')

        self._run(mock_ctx, mocker, _copilot_config(), self._PAYLOAD)

        handler.assert_called_once()
        assert handler.call_args.args[1].images == []

    def test_images_are_collected_by_the_detached_child_not_the_parent(
        self,
        mock_ctx: MagicMock,
        mocker: MockerFixture,
        monkeypatch: pytest.MonkeyPatch,
        handler: MagicMock,
        respawn: MagicMock,
        fs: FakeFilesystem,
    ) -> None:
        """Collecting moves the session's prompt mark past the image, so a parent that collected before detaching
        would leave the child that scans nothing to find."""
        paste = vscode_user_data_dir() / 'agentSessionData' / 'chat-1' / 'attachments' / 'uuid-1' / 'image-1.png'
        fs.create_file(paste, contents=b'\x89PNG\r\n\x1a\n' + b'pasted')
        os.utime(paste, (time.time() - 5, time.time() - 5))
        mocker.patch(
            'cycode.cli.apps.ai_guardrails.ides.copilot._vscode_chat_session_id',
            return_value=self._PAYLOAD['session_id'],
        )
        config = _copilot_config(prompt='Report')  # the parent detaches

        monkeypatch.delenv('_CYCODE_DETACHED', raising=False)
        self._run(mock_ctx, mocker, config, self._PAYLOAD)

        respawn.assert_called_once()
        handler.assert_not_called()
        assert not get_prompt_marks_path().exists()

        monkeypatch.setenv('_CYCODE_DETACHED', '1')
        self._run(mock_ctx, mocker, config, self._PAYLOAD)

        respawn.assert_called_once()
        handler.assert_called_once()
        assert [image.path for image in handler.call_args.args[1].images] == [str(paste)]
        assert self._PAYLOAD['session_id'] in json.loads(get_prompt_marks_path().read_text(encoding='utf-8'))


class TestDefaultIdeParameterViaCli:
    """Tests that verify default IDE parameter works correctly via CLI invocation."""

    def test_scan_command_default_ide_via_cli(self, mocker: MockerFixture) -> None:
        """Test scan_command works with default --ide when invoked via CLI.

        Catches regressions where the default value would no longer match a
        registered IDE name (e.g. after renaming `DEFAULT_IDE_NAME`).
        """
        mocker.patch('cycode.cli.apps.ai_guardrails.scan.scan_command._initialize_clients')
        mocker.patch(
            'cycode.cli.apps.ai_guardrails.scan.scan_command.load_policy',
            return_value={'fail_open': True},
        )
        mock_handler = MagicMock(return_value=HookDecision.allow(AiHookEventType.PROMPT))
        mocker.patch(
            'cycode.cli.apps.ai_guardrails.scan.scan_command.get_handler_for_event',
            return_value=mock_handler,
        )

        runner = CliRunner()
        payload = json.dumps({'hook_event_name': 'beforeSubmitPrompt', 'prompt': 'test'})

        # Invoke via CLI without --ide flag to use default
        result = runner.invoke(ai_guardrails_app, ['scan'], input=payload)

        assert result.exit_code == 0, f'Command failed: {result.output}'
