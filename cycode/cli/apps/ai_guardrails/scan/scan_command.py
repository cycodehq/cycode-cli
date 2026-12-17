"""Scan command for AI guardrails IDE hooks.

Reads a JSON payload from stdin, routes it through the IDE-specific parser and
the shared event handlers, then writes an IDE-specific JSON response to stdout.

The handlers in ``handlers.py`` are agent-agnostic (they return
``HookDecision``); ``IDE.build_hook_response`` is the per-IDE translation step.
"""

from typing import Annotated
from uuid import uuid4

import click
import typer

from cycode.cli.apps.ai_guardrails.ides import DEFAULT_IDE_NAME, get_ide
from cycode.cli.apps.ai_guardrails.ides.base import IDE, HookDecision
from cycode.cli.apps.ai_guardrails.scan.detach import is_detached_child, respawn_detached
from cycode.cli.apps.ai_guardrails.scan.guardrail_config import apply_platform_config, load_guardrail_config
from cycode.cli.apps.ai_guardrails.scan.handlers import get_handler_for_event, should_detach_scan
from cycode.cli.apps.ai_guardrails.scan.policy import load_policy
from cycode.cli.apps.ai_guardrails.scan.types import AiHookEventType
from cycode.cli.apps.ai_guardrails.scan.utils import output_json, read_stdin_text, safe_json_parse
from cycode.cli.exceptions.custom_exceptions import HttpUnauthorizedError
from cycode.cli.utils.get_api_client import (
    get_ai_security_manager_client,
    get_credentials_override,
    get_scan_cycode_client,
)
from cycode.cyclient.base_token_auth_client import BaseTokenAuthClient
from cycode.logger import get_logger

logger = get_logger('AI Guardrails')


def _get_auth_error_message(ctx: typer.Context, error: Exception) -> str:
    """User-friendly message for authentication errors."""
    if isinstance(error, click.ClickException):
        # Missing credentials
        return f'{error.message} Please run `cycode auth` to set up your credentials.'

    if isinstance(error, HttpUnauthorizedError):
        credentials_override = get_credentials_override(ctx)
        if credentials_override:
            return (
                f'Unable to authenticate to Cycode. The credentials set by {credentials_override} were rejected. '
                'They take precedence over `cycode auth`, so unset them or replace them with valid credentials.'
            )

        # Invalid/expired credentials
        return (
            'Unable to authenticate to Cycode. Your credentials are invalid or have expired. '
            'Please run `cycode auth` to update your credentials.'
        )

    # Fallback
    return 'Authentication failed. Please run `cycode auth` to set up your credentials.'


def _deny_for_event(
    event_name: str | AiHookEventType | None,
    user_message: str,
    agent_message: str | None = None,
) -> HookDecision:
    """Build a deny decision matched to ``event_name``'s response shape.

    PROMPT events use the prompt-block shape (no agent_message). For anything
    else — including unknown event names — fall back to FILE_READ since
    FILE_READ and MCP_EXECUTION share the same response shape on both IDEs.
    """
    if event_name == AiHookEventType.PROMPT:
        return HookDecision.deny(AiHookEventType.PROMPT, user_message)
    target = event_name if isinstance(event_name, AiHookEventType) else AiHookEventType.FILE_READ
    return HookDecision.deny(target, user_message, agent_message)


def _should_skip_payload(ide_integration: IDE, payload: dict | None) -> bool:
    """Fast exits that never scan: empty/foreign/synthetic payloads all answer a plain allow."""
    if not payload:
        logger.debug('Empty or invalid JSON payload received')
        return True

    # Prevent cross-IDE processing (e.g. Cursor reading Claude Code hooks
    # from ~/.claude/settings.json).
    if not ide_integration.matches_payload(payload):
        logger.debug(
            'Payload event does not match expected IDE, skipping',
            extra={'hook_event_name': payload.get('hook_event_name'), 'expected_ide': ide_integration.name},
        )
        return True

    # Fork/subagent completions arrive as synthetic user turns (e.g. Claude Code's
    # <task-notification>); they are agent-generated, not user prompts - skip before
    # parse_hook_payload, which reads the transcript and IDE config from disk.
    if ide_integration.is_synthetic_prompt(payload):
        logger.debug('Synthetic prompt detected, skipping scan')
        return True

    return False


def _collect_prompt_images(ide_integration: IDE, payload: dict) -> list[str]:
    """Best-effort: an image that can't be collected goes unscanned, but the prompt text is still scanned."""
    try:
        return ide_integration.collect_prompt_images(payload)
    except Exception as e:
        logger.debug('Failed to collect prompt images, scanning the text only', exc_info=e)
        return []


def _initialize_clients(ctx: typer.Context) -> None:
    """Initialize API clients.

    May raise click.ClickException if credentials are missing,
    or HttpUnauthorizedError if credentials are invalid.
    """
    scan_client = get_scan_cycode_client(ctx)
    ctx.obj['client'] = scan_client
    # Log in before the scan: the scan reports its errors as results that fail open, and only the user can
    # fix rejected credentials.
    if isinstance(scan_client.scan_cycode_client, BaseTokenAuthClient):
        scan_client.scan_cycode_client.get_access_token()

    ai_security_client = get_ai_security_manager_client(ctx)
    ctx.obj['ai_security_client'] = ai_security_client


def scan_command(
    ctx: typer.Context,
    ide: Annotated[
        str,
        typer.Option(
            '--ide',
            help='IDE that sent the payload (e.g., "cursor"). Defaults to cursor.',
            hidden=True,
        ),
    ] = DEFAULT_IDE_NAME,
) -> None:
    """Scan content from AI IDE hooks for secrets.

    Reads a JSON payload from stdin and outputs a JSON response to stdout
    indicating whether to allow or block the action.
    """
    ide_integration = get_ide(ide)

    stdin_data = read_stdin_text().strip()
    payload = safe_json_parse(stdin_data)

    if _should_skip_payload(ide_integration, payload):
        output_json(ide_integration.build_hook_response(HookDecision.allow(AiHookEventType.PROMPT)))
        return

    unified_payload = ide_integration.parse_hook_payload(payload)
    if not unified_payload.generation_id:
        # Not every IDE dialect provides a generation id (e.g. Copilot)
        unified_payload.generation_id = str(uuid4())
    event_name = unified_payload.event_name
    logger.debug(
        'Processing AI guardrails hook',
        extra={'event_name': event_name, 'ide': ide_integration.name},
    )

    # Resolved before any policy/client work: Copilot hooks have no matchers, so
    # every tool call arrives here and unmatched tools must exit fast.
    handler = get_handler_for_event(event_name)
    if handler is None:
        logger.debug('Unknown hook event, allowing by default', extra={'event_name': event_name})
        output_json(ide_integration.build_hook_response(HookDecision.allow(AiHookEventType.PROMPT)))
        return

    # Scans only read the cache; session-start refreshes it, so the hot path never waits on the
    # network. Every guardrail for this event Off: skip entirely - no scan, no event, no auth.
    config = load_guardrail_config()
    if config is not None and config.is_event_off(event_name, ide_integration.name):
        logger.debug('Guardrails are off for this event, allowing', extra={'event_name': event_name})
        output_json(ide_integration.build_hook_response(HookDecision.allow(AiHookEventType.PROMPT)))
        return

    # `or` (not a .get default) - Cursor sends workspace_roots=[] when no folder is open.
    workspace_roots = payload.get('workspace_roots') or ['.']
    policy = load_policy(workspace_roots[0])
    apply_platform_config(policy, config, ide_integration.name)

    # Report mode: nobody consumes the verdict, so hand the scan to a detached
    # child and release the IDE immediately. Runs before any client or network
    # work. A failed respawn falls through to the synchronous path.
    if (
        not is_detached_child()
        and should_detach_scan(config, policy, event_name, ide_integration.name)
        and respawn_detached(stdin_data)
    ):
        return

    try:
        _initialize_clients(ctx)

        if event_name == AiHookEventType.PROMPT:
            # Always sent: the server decides whether to scan them.
            # Here rather than in parse_hook_payload: collecting moves the session's prompt mark forward, so it
            # runs once, after the detach decision - a parent that detached would leave its child nothing to find.
            unified_payload.images = _collect_prompt_images(ide_integration, payload)

        decision = handler(ctx, unified_payload, policy)
        logger.debug('Hook handler completed', extra={'event_name': event_name, 'action': decision.action.value})
        output_json(ide_integration.build_hook_response(decision))

    except (click.ClickException, HttpUnauthorizedError) as e:
        output_json(
            ide_integration.build_hook_response(
                _deny_for_event(event_name, _get_auth_error_message(ctx, e), 'Authentication required')
            )
        )

    except Exception as e:
        logger.error('Hook handler failed', exc_info=e)
        if policy.get('fail_open', True):
            output_json(ide_integration.build_hook_response(HookDecision.allow(AiHookEventType.PROMPT)))
            return
        output_json(
            ide_integration.build_hook_response(
                _deny_for_event(
                    event_name,
                    'Cycode guardrails error - blocking due to fail-closed policy'
                    if event_name == AiHookEventType.PROMPT
                    else 'Cycode guardrails error',
                    'Blocking due to fail-closed policy',
                )
            )
        )
