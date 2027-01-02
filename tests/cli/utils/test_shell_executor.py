import json
import sys

import pytest

from cycode.cli.utils.shell_executor import shell


def test_command_does_not_get_cycode_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    credentials = ('CYCODE_CLIENT_ID', 'CYCODE_CLIENT_SECRET', 'CYCODE_ID_TOKEN')
    for name in credentials:
        monkeypatch.setenv(name, 'secret')
    monkeypatch.setenv('REGISTRY_TOKEN', 'needed-by-build-tools')

    env = json.loads(shell([sys.executable, '-c', 'import json, os; print(json.dumps(dict(os.environ)))']))

    assert not set(credentials) & set(env)
    assert env['REGISTRY_TOKEN'] == 'needed-by-build-tools'
