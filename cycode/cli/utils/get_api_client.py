from typing import TYPE_CHECKING, Union

import click

from cycode.cli.config import CYCODE_CLIENT_ID_ENV_VAR_NAME, CYCODE_CLIENT_SECRET_ENV_VAR_NAME
from cycode.cli.user_settings.credentials_manager import CredentialsManager
from cycode.cyclient.client_creator import (
    create_ai_security_manager_client,
    create_import_sbom_client,
    create_report_client,
    create_scan_client,
)

if TYPE_CHECKING:
    import typer

    from cycode.cyclient.ai_security_manager_client import AISecurityManagerClient
    from cycode.cyclient.import_sbom_client import ImportSbomClient
    from cycode.cyclient.report_client import ReportClient
    from cycode.cyclient.scan_client import ScanClient


def _get_cycode_client(
    create_client_func: callable,
    client_id: str | None,
    client_secret: str | None,
    hide_response_log: bool,
    id_token: str | None = None,
) -> Union['ScanClient', 'ReportClient', 'ImportSbomClient', 'AISecurityManagerClient']:
    if client_id and id_token:
        return create_client_func(client_id, None, hide_response_log, id_token)

    if not client_id or not id_token:
        oidc_client_id, oidc_id_token = _get_configured_oidc_credentials()
        if oidc_client_id and oidc_id_token:
            return create_client_func(oidc_client_id, None, hide_response_log, oidc_id_token)
        if oidc_id_token and not oidc_client_id:
            raise click.ClickException('Cycode client id needed for OIDC authentication.')

    if not client_id or not client_secret:
        client_id, client_secret = _get_configured_credentials()
        if not client_id:
            raise click.ClickException('Cycode client id needed.')
        if not client_secret:
            raise click.ClickException('Cycode client secret is needed.')

    return create_client_func(client_id, client_secret, hide_response_log, None)


def get_scan_cycode_client(ctx: 'typer.Context') -> 'ScanClient':
    client_id = ctx.obj.get('client_id')
    client_secret = ctx.obj.get('client_secret')
    id_token = ctx.obj.get('id_token')
    hide_response_log = not ctx.obj.get('show_secret', False)
    return _get_cycode_client(create_scan_client, client_id, client_secret, hide_response_log, id_token)


def get_report_cycode_client(ctx: 'typer.Context', hide_response_log: bool = True) -> 'ReportClient':
    client_id = ctx.obj.get('client_id')
    client_secret = ctx.obj.get('client_secret')
    id_token = ctx.obj.get('id_token')
    return _get_cycode_client(create_report_client, client_id, client_secret, hide_response_log, id_token)


def get_import_sbom_cycode_client(ctx: 'typer.Context', hide_response_log: bool = True) -> 'ImportSbomClient':
    client_id = ctx.obj.get('client_id')
    client_secret = ctx.obj.get('client_secret')
    id_token = ctx.obj.get('id_token')
    return _get_cycode_client(create_import_sbom_client, client_id, client_secret, hide_response_log, id_token)


def get_ai_security_manager_client(ctx: 'typer.Context', hide_response_log: bool = True) -> 'AISecurityManagerClient':
    client_id = ctx.obj.get('client_id')
    client_secret = ctx.obj.get('client_secret')
    id_token = ctx.obj.get('id_token')
    return _get_cycode_client(create_ai_security_manager_client, client_id, client_secret, hide_response_log, id_token)


def get_credentials_override(ctx: 'typer.Context') -> str | None:
    """Name the source of client credentials that take precedence over credentials.yaml, if any.

    `cycode auth` only writes credentials.yaml, so signing in cannot replace credentials from these sources.
    """
    if ctx.obj.get('client_id') and ctx.obj.get('client_secret'):
        return 'the --client-id and --client-secret options'

    client_id, client_secret = CredentialsManager.get_credentials_from_environment_variables()
    if client_id is not None and client_secret is not None:
        return f'the {CYCODE_CLIENT_ID_ENV_VAR_NAME} and {CYCODE_CLIENT_SECRET_ENV_VAR_NAME} environment variables'

    return None


def _get_configured_credentials() -> tuple[str, str]:
    credentials_manager = CredentialsManager()
    return credentials_manager.get_credentials()


def _get_configured_oidc_credentials() -> tuple[str | None, str | None]:
    credentials_manager = CredentialsManager()
    return credentials_manager.get_oidc_credentials()
