import io
import json
from unittest.mock import MagicMock

from rich.console import Console

from cycode.cli.models import CliError
from cycode.cli.printers.json_printer import JsonPrinter


def test_scan_errors_keep_their_fields() -> None:
    ctx = MagicMock(obj={})
    output = io.StringIO()
    printer = JsonPrinter(ctx, Console(file=output), Console(file=io.StringIO()))

    printer.print_scan_results([], {'scan-id': CliError('scan_error', 'Failed', soft_fail=True)})

    assert json.loads(output.getvalue())['errors'] == [{'code': 'scan_error', 'message': 'Failed', 'soft_fail': True}]
