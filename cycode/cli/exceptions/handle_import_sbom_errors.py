from typing import NoReturn

import typer

from cycode.cli.exceptions.custom_exceptions import (
    KNOWN_USER_FRIENDLY_REQUEST_ERRORS,
    RequestHttpError,
    RequestTimeoutError,
)
from cycode.cli.exceptions.handle_errors import handle_errors
from cycode.cli.models import CliError, CliErrors


def handle_import_sbom_exception(ctx: typer.Context, err: Exception) -> NoReturn:
    errors: CliErrors = {
        **KNOWN_USER_FRIENDLY_REQUEST_ERRORS,
        RequestHttpError: CliError(
            code='cycode_error',
            message='Cycode was unable to import this SBOM',
            api_error_code=getattr(err, 'api_error_code', None),
        ),
        RequestTimeoutError: CliError(
            code='timeout_error',
            message='The request timed out, but Cycode may still have imported this SBOM. '
            'Please check it in Cycode before you try again',
        ),
    }
    handle_errors(ctx, err, errors)

    # handle_errors returns after a known error, and the command would exit with 0
    raise typer.Exit(1)
