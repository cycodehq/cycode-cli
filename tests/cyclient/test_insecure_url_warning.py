from typing import TYPE_CHECKING

import pytest

from cycode.cyclient import config

if TYPE_CHECKING:
    from pytest_mock import MockerFixture


@pytest.mark.parametrize('url', ['http://onprem.local', 'HTTP://10.0.0.5:8080'])
def test_warns_on_http(mocker: 'MockerFixture', url: str) -> None:
    warning = mocker.patch.object(config.logger, 'warning')

    config.warn_if_insecure_url('API URL', url)

    warning.assert_called_once()


@pytest.mark.parametrize('url', ['https://api.cycode.com', 'https://onprem.local'])
def test_no_warning_on_https(mocker: 'MockerFixture', url: str) -> None:
    warning = mocker.patch.object(config.logger, 'warning')

    config.warn_if_insecure_url('API URL', url)

    warning.assert_not_called()
