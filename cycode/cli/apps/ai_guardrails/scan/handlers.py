"""Hook handlers for AI IDE events.

Each handler receives a unified payload and policy, applies the scan + policy
logic, and returns a canonical ``HookDecision``. ``scan_command`` translates
that decision into the IDE-specific JSON response via ``IDE.build_hook_response``.

Handlers are agent-agnostic by design — adding a new IDE doesn't require
touching any handler in this module.
"""

import json
import os
import sys
import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from gettext import ngettext
from typing import TYPE_CHECKING, Any, NamedTuple

import typer

if TYPE_CHECKING:
    from cycode.cli.apps.ai_guardrails.scan.guardrail_config import GuardrailConfig

from cycode.cli.apps.ai_guardrails.consts import GuardrailsMode, PolicyMode
from cycode.cli.apps.ai_guardrails.ides.base import HookDecision
from cycode.cli.apps.ai_guardrails.scan.mcp_server_status import is_enforced, load_mcp_server_statuses
from cycode.cli.apps.ai_guardrails.scan.payload import AIHookPayload
from cycode.cli.apps.ai_guardrails.scan.policy import get_policy_value
from cycode.cli.apps.ai_guardrails.scan.prompt_images import PromptImage, read_prompt_image
from cycode.cli.apps.ai_guardrails.scan.types import (
    SECRETS_BLOCK_REASON_BY_EVENT_TYPE,
    AiHookEventType,
    AIHookOutcome,
    BlockReason,
)
from cycode.cli.apps.ai_guardrails.scan.utils import build_violation_summary, is_denied_path, truncate_utf8
from cycode.cli.apps.scan.code_scanner import _get_scan_documents_thread_func
from cycode.cli.apps.scan.scan_parameters import get_scan_parameters
from cycode.cli.cli_types import ScanTypeOption, SeverityOption
from cycode.cli.exceptions.custom_exceptions import HttpUnauthorizedError
from cycode.cli.files_collector.file_excluder import is_path_configured_in_exclusions
from cycode.cli.models import Document
from cycode.cli.utils.host_info import get_hostname, get_serial_number
from cycode.cli.utils.progress_bar import DummyProgressBar, ScanProgressBarSection
from cycode.cyclient.base_token_auth_client import BaseTokenAuthClient
from cycode.logger import get_logger

logger = get_logger('AI Guardrails')

HandlerFn = Callable[[typer.Context, AIHookPayload, dict], HookDecision]

_TEXT_DOCUMENT_NAME = 'prompt-content.txt'


def _ignore_commands(shas: tuple[str, ...]) -> list[str]:
    """Ready-to-run ignore commands, one per finding, in the order the findings are listed.

    Names the binary running this hook, which may not be on PATH (e.g. MDM installs). Repo scope: it lands in
    the cwd's .cycode/config.yaml, which matches where the hook reads it as long as the agent runs it.
    """
    executable = sys.executable if getattr(sys, 'frozen', False) else sys.argv[0]
    if ' ' in executable:
        executable = f'"{executable}"'
    return [f'`{executable} ignore --by-sha {sha}`' for sha in shas]


def _with_ignore_commands(shas: tuple[str, ...], one: str, many: str) -> str:
    """`one` formatted with the single command, or `many` followed by the commands as a list; '' without shas."""
    commands = _ignore_commands(shas)
    if len(commands) == 1:
        return one.format(command=commands[0])
    if commands:
        return many + ''.join(f'\n  {command}' for command in commands)
    return ''


def _false_positive_user_hint(shas: tuple[str, ...]) -> str:
    # The agent never saw the blocked prompt, so the command has to be complete for the developer to pass on
    return _with_ignore_commands(
        shas,
        one='Not a real secret? Ask your code agent to run {command}, then resend.',
        many='Not real secrets? Ask your code agent to run the command for each one, then resend:',
    )


def _false_positive_agent_hint(shas: tuple[str, ...]) -> str:
    # Ignoring is the developer's call; the agent may run it for them, but only once they confirm
    return 'Tell the user what was blocked.' + _with_ignore_commands(
        shas,
        one=' Only if the user confirms it is a false positive, run {command} and retry.',
        many=' Only for a finding the user confirms is a false positive, run its command and retry:',
    )


class ScanOutcome(NamedTuple):
    """What one guardrail scan came back with; the verdict is the server's, which applied the tenant's floors."""

    violation_summary: str | None = None
    scan_id: str | None = None
    verdict: GuardrailsMode | None = None
    shas: tuple[str, ...] = ()


NO_SCAN = ScanOutcome()


def _parse_verdict(verdict: str | None) -> GuardrailsMode | None:
    """The server spells the verdict "Block"/"Report" and omits it when the scan found nothing to decide on."""
    if not verdict:
        return None
    try:
        return GuardrailsMode(verdict.lower())
    except ValueError:
        logger.debug('Ignoring unknown guardrail verdict, %s', {'verdict': verdict})
        return None


def handle_before_submit_prompt(ctx: typer.Context, payload: AIHookPayload, policy: dict) -> HookDecision:
    """Scan prompt text, and the images attached to it, for secrets before it's sent to the AI model."""
    ai_client = ctx.obj['ai_security_client']

    prompt = payload.prompt or ''
    max_bytes = get_policy_value(policy, 'secrets', 'max_bytes', default=200000)
    timeout_ms = get_policy_value(policy, 'secrets', 'timeout_ms', default=30000)
    clipped = truncate_utf8(prompt, max_bytes)

    scan_id = None
    report_event = True
    block_reason = None
    outcome = AIHookOutcome.ALLOWED
    error_message = None

    try:
        scan_outcome = _scan_text_for_secrets(
            ctx, clipped, timeout_ms, payload=payload, event_type=AiHookEventType.PROMPT, images=payload.images
        )
        scan_id = scan_outcome.scan_id

        if scan_outcome.violation_summary:
            block_reason = SECRETS_BLOCK_REASON_BY_EVENT_TYPE[AiHookEventType.PROMPT]
            if scan_outcome.verdict == GuardrailsMode.BLOCK:
                outcome = AIHookOutcome.BLOCKED
                secrets = ngettext('secret', 'secrets', len(scan_outcome.shas))
                user_message = f'{scan_outcome.violation_summary}\nRemove the {secrets} and resend.'
                if scan_outcome.shas:
                    user_message += f'\n{_false_positive_user_hint(scan_outcome.shas)}'
                return HookDecision.deny(AiHookEventType.PROMPT, user_message)
            outcome = AIHookOutcome.WARNED
        return HookDecision.allow(AiHookEventType.PROMPT)
    except Exception as e:
        # Reporting a rejected login needs another login, which would only add a failed one toward the lockout.
        report_event = not isinstance(e, HttpUnauthorizedError)
        outcome = (
            AIHookOutcome.ALLOWED if get_policy_value(policy, 'fail_open', default=True) else AIHookOutcome.BLOCKED
        )
        block_reason = BlockReason.SCAN_FAILURE
        error_message = str(e)
        raise
    finally:
        if report_event:
            ai_client.create_event(
                payload,
                AiHookEventType.PROMPT,
                outcome,
                scan_id=scan_id,
                block_reason=block_reason,
                error_message=error_message,
            )


def handle_before_read_file(ctx: typer.Context, payload: AIHookPayload, policy: dict) -> HookDecision:
    """Block sensitive paths and scan file content for secrets."""
    ai_client = ctx.obj['ai_security_client']

    file_read_config = get_policy_value(policy, 'file_read', default={})
    file_path = payload.file_path or ''
    path_mode = get_effective_mode(file_read_config, action_key='path_action')

    scan_id = None
    report_event = True
    block_reason = None
    outcome = AIHookOutcome.ALLOWED
    error_message = None

    try:
        is_sensitive_path = is_denied_path(file_path, policy)
        if is_sensitive_path:
            block_reason = BlockReason.SENSITIVE_PATH
            if path_mode == GuardrailsMode.BLOCK:
                outcome = AIHookOutcome.BLOCKED
                user_message = f'Cycode blocked sending {file_path} to the AI (sensitive path policy).'
                return HookDecision.deny(
                    AiHookEventType.FILE_READ,
                    user_message,
                    'This file path is classified as sensitive; do not read/send it to the model.',
                )
            # Warn mode: if content scan is enabled, emit a separate event for the
            # sensitive path so the finally block can independently track the scan result.
            # It gets its own id: the scan's event keeps the payload's, which the scan records.
            outcome = AIHookOutcome.WARNED
            if get_policy_value(file_read_config, 'scan_content', default=True):
                ai_client.create_event(
                    replace(payload, hook_event_id=str(uuid.uuid4())),
                    AiHookEventType.FILE_READ,
                    outcome,
                    block_reason=BlockReason.SENSITIVE_PATH,
                    file_path=payload.file_path,
                )
                block_reason = None
                outcome = AIHookOutcome.ALLOWED

        if get_policy_value(file_read_config, 'scan_content', default=True):
            scan_outcome = _scan_path_for_secrets(ctx, file_path, policy, payload=payload)
            scan_id = scan_outcome.scan_id
            if scan_outcome.violation_summary:
                block_reason = SECRETS_BLOCK_REASON_BY_EVENT_TYPE[AiHookEventType.FILE_READ]
                if scan_outcome.verdict == GuardrailsMode.BLOCK:
                    outcome = AIHookOutcome.BLOCKED
                    user_message = (
                        f'Cycode blocked reading {file_path} because it contains a secret.\n'
                        f'{scan_outcome.violation_summary}'
                    )
                    return HookDecision.deny(
                        AiHookEventType.FILE_READ, user_message, _false_positive_agent_hint(scan_outcome.shas)
                    )
                outcome = AIHookOutcome.WARNED
                user_message = f'Cycode detected secrets in {file_path}.\n{scan_outcome.violation_summary}'
                return HookDecision.ask(
                    AiHookEventType.FILE_READ,
                    user_message,
                    'Possible secrets detected; proceed with caution.',
                )

        if is_sensitive_path:
            user_message = f'Cycode flagged {file_path} as sensitive. Allow reading?'
            return HookDecision.ask(
                AiHookEventType.FILE_READ,
                user_message,
                'This file path is classified as sensitive; proceed with caution.',
            )

        return HookDecision.allow(AiHookEventType.FILE_READ)
    except Exception as e:
        # Reporting a rejected login needs another login, which would only add a failed one toward the lockout.
        report_event = not isinstance(e, HttpUnauthorizedError)
        outcome = (
            AIHookOutcome.ALLOWED if get_policy_value(policy, 'fail_open', default=True) else AIHookOutcome.BLOCKED
        )
        block_reason = BlockReason.SCAN_FAILURE
        error_message = str(e)
        raise
    finally:
        if report_event:
            ai_client.create_event(
                payload,
                AiHookEventType.FILE_READ,
                outcome,
                scan_id=scan_id,
                block_reason=block_reason,
                error_message=error_message,
                file_path=payload.file_path,
            )


@dataclass(frozen=True)
class _ArgScanFeature:
    """Configuration for a "scan some text and decide" event.

    MCP execution and command exec share identical scan-and-decide logic;
    only the event type and user-facing messages differ.
    """

    event_type: AiHookEventType
    deny_message: Callable[[str], str]
    deny_agent_message: str
    ask_message: Callable[[str], str]
    ask_agent_message: str
    scan_enabled: bool = True


class _PreScanFinding(NamedTuple):
    """A finding on the call itself (e.g. an unauthorized MCP server), made before the text scan."""

    block_reason: BlockReason
    mode: GuardrailsMode
    deny_message: str
    deny_agent_message: str


def _handle_arg_scan(
    ctx: typer.Context,
    payload: AIHookPayload,
    policy: dict,
    feature: _ArgScanFeature,
    scan_text: str,
    pre_scan_finding: _PreScanFinding | None = None,
) -> HookDecision:
    """Shared scan + decision flow for MCP_EXECUTION and COMMAND_EXEC events.

    A Report-mode pre-scan finding still scans, and a secret found then takes over the response.
    """
    ai_client = ctx.obj['ai_security_client']

    max_bytes = get_policy_value(policy, 'secrets', 'max_bytes', default=200000)
    timeout_ms = get_policy_value(policy, 'secrets', 'timeout_ms', default=30000)
    clipped = truncate_utf8(scan_text, max_bytes)

    scan_id = None
    report_event = True
    block_reason = None
    outcome = AIHookOutcome.ALLOWED
    error_message = None

    try:
        if pre_scan_finding is not None:
            block_reason = pre_scan_finding.block_reason
            if pre_scan_finding.mode == GuardrailsMode.BLOCK:
                outcome = AIHookOutcome.BLOCKED
                return HookDecision.deny(
                    feature.event_type, pre_scan_finding.deny_message, pre_scan_finding.deny_agent_message
                )
            outcome = AIHookOutcome.WARNED

        if not feature.scan_enabled:
            return HookDecision.allow(feature.event_type)

        scan_outcome = _scan_text_for_secrets(
            ctx,
            clipped,
            timeout_ms,
            payload=payload,
            event_type=feature.event_type,
        )
        scan_id = scan_outcome.scan_id
        if scan_outcome.violation_summary:
            block_reason = SECRETS_BLOCK_REASON_BY_EVENT_TYPE[feature.event_type]
            if scan_outcome.verdict == GuardrailsMode.BLOCK:
                outcome = AIHookOutcome.BLOCKED
                return HookDecision.deny(
                    feature.event_type,
                    feature.deny_message(scan_outcome.violation_summary),
                    f'{feature.deny_agent_message} {_false_positive_agent_hint(scan_outcome.shas)}',
                )
            outcome = AIHookOutcome.WARNED
            return HookDecision.ask(
                feature.event_type,
                feature.ask_message(scan_outcome.violation_summary),
                feature.ask_agent_message,
            )

        return HookDecision.allow(feature.event_type)
    except Exception as e:
        # Reporting a rejected login needs another login, which would only add a failed one toward the lockout.
        report_event = not isinstance(e, HttpUnauthorizedError)
        outcome = (
            AIHookOutcome.ALLOWED if get_policy_value(policy, 'fail_open', default=True) else AIHookOutcome.BLOCKED
        )
        block_reason = BlockReason.SCAN_FAILURE
        error_message = str(e)
        raise
    finally:
        if report_event:
            ai_client.create_event(
                payload,
                feature.event_type,
                outcome,
                scan_id=scan_id,
                block_reason=block_reason,
                error_message=error_message,
            )


def _check_mcp_server_authorization(payload: AIHookPayload, policy: dict) -> _PreScanFinding | None:
    """Fails open: no server name or no cached statuses lets the call through."""
    mcp_config = get_policy_value(policy, 'mcp', default={})
    if not get_policy_value(mcp_config, 'check_server', default=False):
        return None

    server_name = payload.mcp_server_name
    if not server_name:
        logger.debug('No MCP server name in the payload; skipping the server authorization check')
        return None

    statuses = load_mcp_server_statuses()
    if statuses is None:
        logger.debug('No cached MCP server statuses; skipping the server authorization check')
        return None

    status = statuses.status_of(server_name)
    treat_unreviewed = statuses.treat_unreviewed_as_unauthorized
    if not is_enforced(status, treat_unreviewed):
        return None

    logger.debug(
        'MCP server is not authorized, %s',
        {'mcp_server_name': server_name, 'status': status, 'treat_unreviewed': treat_unreviewed},
    )
    return _PreScanFinding(
        block_reason=BlockReason.UNAUTHORIZED_MCP_SERVER,
        mode=get_effective_mode(mcp_config, action_key='server_action'),
        deny_message=(
            f"Cycode blocked MCP server '{server_name}': it is not authorized in your organization. "
            'Contact your admin to authorize it.'
        ),
        deny_agent_message=(
            f"The MCP server '{server_name}' is not authorized in this organization. "
            'Do not retry its tools or reach it another way.'
        ),
    )


def handle_before_mcp_execution(ctx: typer.Context, payload: AIHookPayload, policy: dict) -> HookDecision:
    """Check the MCP server is authorized, then scan the tool arguments for secrets."""
    tool = payload.mcp_tool_name or 'unknown'
    args = payload.mcp_arguments or {}
    args_text = args if isinstance(args, str) else json.dumps(args)
    return _handle_arg_scan(
        ctx,
        payload,
        policy,
        _ArgScanFeature(
            event_type=AiHookEventType.MCP_EXECUTION,
            deny_message=lambda v: (
                f'Cycode blocked MCP tool call "{tool}" because its arguments contain a secret.\n{v}'
            ),
            deny_agent_message='Do not pass secrets to tools. Use secret references (name/id) instead.',
            ask_message=lambda v: f'Allow MCP tool call "{tool}"?\n{v}',
            ask_agent_message='Possible secrets detected in tool arguments; proceed with caution.',
            scan_enabled=get_policy_value(policy, 'mcp', 'scan_args', default=True),
        ),
        scan_text=args_text,
        pre_scan_finding=_check_mcp_server_authorization(payload, policy),
    )


def get_handler_for_event(event_type: str) -> HandlerFn | None:
    """Look up the handler for a canonical event type."""
    handlers: dict[str, HandlerFn] = {
        AiHookEventType.PROMPT.value: handle_before_submit_prompt,
        AiHookEventType.FILE_READ.value: handle_before_read_file,
        AiHookEventType.MCP_EXECUTION.value: handle_before_mcp_execution,
    }
    return handlers.get(event_type)


def get_effective_mode(feature_config: dict, action_key: str = 'action') -> GuardrailsMode:
    """A guardrail's action is its matrix cell: block, or warn (report) for everything else."""
    action = get_policy_value(feature_config, action_key, default=PolicyMode.BLOCK)
    return GuardrailsMode.BLOCK if action == PolicyMode.BLOCK else GuardrailsMode.REPORT


def should_detach_scan(
    config: 'GuardrailConfig | None',
    policy: dict,
    event_name: str,
    ide_name: str | None,
) -> bool:
    """Whether this event's scan is safe to run detached.

    Report mode never blocks, so nobody consumes the verdict. The platform config is the only
    mode source: without a cache the scan stays synchronous (never detach on an assumption).
    Fail-closed configs also stay synchronous: their deny on scan failure must reach the IDE.
    """
    if config is None:
        return False
    if not get_policy_value(policy, 'fail_open', default=True):
        return False
    return not config.can_event_block(event_name, ide_name)


def build_ai_guardrails_scan_parameters(
    ctx: typer.Context,
    paths: tuple[str, ...] | None,
    payload: AIHookPayload,
    event_type: AiHookEventType,
) -> dict:
    scan_parameters = get_scan_parameters(ctx, paths)
    scan_parameters.setdefault('metadata', {})['ai_guardrails'] = {
        'ide_provider': payload.ide_provider,
        'detection_source': SECRETS_BLOCK_REASON_BY_EVENT_TYPE[event_type].value,
        'device_id': get_serial_number(),
        'device_hostname': get_hostname(),
        'conversation_id': payload.conversation_id,
        'generation_id': payload.generation_id,
        'hook_event_id': payload.hook_event_id,
        'ide_user_email': payload.ide_user_email,
        'mcp_server_name': payload.mcp_server_name,
        'mcp_tool_name': payload.mcp_tool_name,
    }
    return scan_parameters


def _setup_scan_context(ctx: typer.Context) -> typer.Context:
    """Set up minimal context for scan_documents without progress bars or printing."""
    ctx.obj['progress_bar'] = DummyProgressBar([ScanProgressBarSection])
    ctx.obj['sync'] = True
    ctx.obj['scan_type'] = ScanTypeOption.SECRET
    ctx.obj['severity_threshold'] = SeverityOption.INFO
    ctx.info_name = 'ai_guardrails'
    return ctx


def _run_scan(scan_func: Callable, documents: list[Document], scan_result: dict[str, Any]) -> None:
    try:
        scan_result['value'] = scan_func(documents)
    except BaseException as e:
        scan_result['error'] = e


def _perform_scan(
    ctx: typer.Context, documents: list[Document], scan_parameters: dict, timeout_seconds: float
) -> ScanOutcome:
    """Run a scan on documents.

    Raises on scan failure / timeout so the fail-open policy can take over.
    """
    if not documents:
        return NO_SCAN

    scan_batch_thread_func = _get_scan_documents_thread_func(
        ctx, is_git_diff=False, is_commit_range=False, scan_parameters=scan_parameters
    )
    token_client = ctx.obj['client'].scan_cycode_client

    def log_in_and_scan(batch: list[Document]) -> tuple:
        # The scan reports its errors as results, which fail open, but only the user can fix rejected
        # credentials. Logging in first, inside the timed thread, lets that error reach the hook as itself.
        if isinstance(token_client, BaseTokenAuthClient):
            token_client.get_access_token()
        return scan_batch_thread_func(batch)

    scan_result: dict[str, Any] = {}
    scan_thread = threading.Thread(target=_run_scan, args=(log_in_and_scan, documents, scan_result), daemon=True)
    scan_thread.start()
    scan_thread.join(timeout_seconds)
    if scan_thread.is_alive():
        logger.debug('Scan timed out after %s seconds', timeout_seconds)
        raise RuntimeError(f'Scan timed out after {timeout_seconds} seconds')
    if 'error' in scan_result:
        raise scan_result['error']

    _, error, local_scan_result = scan_result['value']

    # Check if scan failed - raise exception to trigger fail_open policy
    if error:
        raise RuntimeError(error.message)

    if not local_scan_result:
        return NO_SCAN

    violation_summary, shas = (
        build_violation_summary([local_scan_result]) if local_scan_result.issue_detected else (None, ())
    )
    return ScanOutcome(
        violation_summary=violation_summary,
        scan_id=local_scan_result.scan_id,
        verdict=_parse_verdict(local_scan_result.verdict),
        shas=shas,
    )


def _scan_documents_for_secrets(
    ctx: typer.Context,
    documents: list[Document],
    timeout_ms: int,
    payload: AIHookPayload,
    event_type: AiHookEventType,
    paths: tuple[str, ...] | None = None,
) -> ScanOutcome:
    """Scan in-memory documents for secrets, all in one scan; no documents means no scan."""
    if not documents:
        return NO_SCAN

    scan_ctx = _setup_scan_context(ctx)
    timeout_seconds = timeout_ms / 1000.0
    scan_parameters = build_ai_guardrails_scan_parameters(scan_ctx, paths, payload, event_type)
    return _perform_scan(scan_ctx, documents, scan_parameters, timeout_seconds)


def _image_documents(images: Sequence[PromptImage]) -> list[Document]:
    """One bytes document per attached image.

    The entry name keeps an image extension because the server picks the files to scan by extension as well as
    signature. The original path stays on the document, to name the image in the block message.
    """
    return [
        Document(
            path=f'image-{index}-{image.file_name}',
            content=image.content,
            is_git_diff_format=False,
            absolute_path=image.path,
        )
        for index, image in enumerate(images, start=1)
    ]


def _scan_text_for_secrets(
    ctx: typer.Context,
    text: str,
    timeout_ms: int,
    payload: AIHookPayload,
    event_type: AiHookEventType,
    images: Sequence[PromptImage] = (),
) -> ScanOutcome:
    """Scan text, and the images attached with it, for secrets in one scan."""
    documents = [Document(path=_TEXT_DOCUMENT_NAME, content=text, is_git_diff_format=False)] if text else []
    documents.extend(_image_documents(images))
    return _scan_documents_for_secrets(ctx, documents, timeout_ms, payload, event_type)


def _file_document(file_path: str, max_bytes: int) -> Document:
    """The file to scan as a document: an image as its bytes, anything else as its text, up to ``max_bytes``.

    An image is what a prompt's attachment is scanned as (read_prompt_image). Its name keeps its format's extension
    (PromptImage.file_name), as the server picks the files to scan by extension as well as signature.
    """
    image_content = read_prompt_image(file_path)
    if image_content is not None:
        image = PromptImage(path=file_path, content=image_content)
        return Document(path=image.file_name, content=image.content, is_git_diff_format=False, absolute_path=file_path)

    with open(file_path, encoding='utf-8', errors='replace') as f:
        content = f.read(max_bytes)
    return Document(path=os.path.basename(file_path), content=content, is_git_diff_format=False)


def _scan_path_for_secrets(
    ctx: typer.Context,
    file_path: str,
    policy: dict,
    payload: AIHookPayload,
) -> ScanOutcome:
    """Scan a file path for secrets."""
    if not file_path or not os.path.isfile(file_path):
        return NO_SCAN

    if is_path_configured_in_exclusions(str(ScanTypeOption.SECRET), os.path.abspath(file_path)):
        logger.debug('Skipping scan; the path is in the ignore paths list, %s', {'file_path': file_path})
        return NO_SCAN

    max_bytes = get_policy_value(policy, 'secrets', 'max_bytes', default=200000)
    document = _file_document(file_path, max_bytes)

    timeout_ms = get_policy_value(policy, 'secrets', 'timeout_ms', default=30000)

    return _scan_documents_for_secrets(
        ctx, [document], timeout_ms, payload, AiHookEventType.FILE_READ, paths=(file_path,)
    )
