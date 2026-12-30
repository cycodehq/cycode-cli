from pathlib import Path
from typing import Annotated

import click
import typer

from cycode.cli.cli_types import BusinessImpactOption
from cycode.cli.exceptions.handle_import_sbom_errors import handle_import_sbom_exception
from cycode.cli.models import CliResult
from cycode.cli.utils.get_api_client import get_import_sbom_cycode_client
from cycode.cyclient.import_sbom_client import ImportSbomParameters


def _validate_sbom_id(sbom_id: str | None) -> str | None:
    if sbom_id is not None and not sbom_id.strip():
        raise typer.BadParameter('The SBOM ID cannot be empty.')
    return sbom_id


def _require_options(ctx: typer.Context, options: dict[str, str | None]) -> None:
    for option, value in options.items():
        if value is None:
            raise click.MissingParameter(ctx=ctx, param_type='option', param_hint=f"'{option}'")


def _warn_about_ignored_options(ctx: typer.Context, options: dict[str, str | list[str] | None]) -> None:
    ignored_options = [option for option, value in options.items() if value]
    if ignored_options:
        # stderr keeps the JSON output valid
        ctx.obj['console_printer'].console_err.print(
            f'[yellow]Warning: {", ".join(ignored_options)} ignored. '
            'With --id only the file is replaced, and the other details of the SBOM stay the same.[/]',
            highlight=False,
        )


def _import_sbom(ctx: typer.Context, import_parameters: ImportSbomParameters, path: Path) -> None:
    client = get_import_sbom_cycode_client(ctx)

    try:
        sbom_id = client.request_sbom_import_execution(import_parameters, path)
        _print_success(ctx, 'SBOM imported successfully', sbom_id)
    except Exception as e:
        handle_import_sbom_exception(ctx, e)


def _replace_sbom(ctx: typer.Context, sbom_id: str, path: Path) -> None:
    client = get_import_sbom_cycode_client(ctx)

    try:
        new_sbom_id = client.request_sbom_replace_execution(sbom_id, path)
        _print_success(ctx, 'SBOM replaced successfully. Use the new ID for the next replace', new_sbom_id)
    except Exception as e:
        handle_import_sbom_exception(ctx, e)


def _print_success(ctx: typer.Context, message: str, sbom_id: str | None) -> None:
    data = {'id': sbom_id} if sbom_id else None
    ctx.obj['console_printer'].print_result(CliResult(success=True, message=message, data=data))


def sbom_command(
    ctx: typer.Context,
    path: Annotated[
        Path,
        typer.Argument(
            exists=True, resolve_path=True, dir_okay=False, readable=True, help='Path to SBOM file.', show_default=False
        ),
    ],
    sbom_name: Annotated[
        str | None,
        typer.Option(
            '--name', '-n', help='SBOM Name. Required unless --id is set.', case_sensitive=False, show_default=False
        ),
    ] = None,
    vendor: Annotated[
        str | None,
        typer.Option(
            '--vendor', '-v', help='Vendor Name. Required unless --id is set.', case_sensitive=False, show_default=False
        ),
    ] = None,
    sbom_id: Annotated[
        str | None,
        typer.Option(
            '--id',
            help='ID of an imported SBOM. Replaces the file of that SBOM instead of importing a new one. '
            'The SBOM gets a new ID.',
            show_default=False,
            callback=_validate_sbom_id,
        ),
    ] = None,
    labels: Annotated[
        list[str] | None,
        typer.Option(
            '--label', '-l', help='Label, can be specified multiple times.', case_sensitive=False, show_default=False
        ),
    ] = None,
    owners: Annotated[
        list[str] | None,
        typer.Option(
            '--owner',
            '-o',
            help='Email address of a user in Cycode platform, can be specified multiple times.',
            case_sensitive=True,
            show_default=False,
        ),
    ] = None,
    business_impact: Annotated[
        BusinessImpactOption | None,
        typer.Option(
            '--business-impact',
            '-b',
            help='Business Impact. Cycode uses Low if it is not set.',
            case_sensitive=True,
            show_default=False,
        ),
    ] = None,
) -> None:
    """Import SBOM, or replace the file of an imported SBOM with --id."""
    if sbom_id is not None:
        _warn_about_ignored_options(
            ctx,
            {
                '--name': sbom_name,
                '--vendor': vendor,
                '--label': labels,
                '--owner': owners,
                '--business-impact': business_impact,
            },
        )
        _replace_sbom(ctx, sbom_id, path)
        return

    _require_options(ctx, {'--name': sbom_name, '--vendor': vendor})
    import_parameters = ImportSbomParameters(
        Name=sbom_name,
        Vendor=vendor,
        BusinessImpact=business_impact,
        Labels=labels,
        Owners=owners,
    )
    _import_sbom(ctx, import_parameters, path)
