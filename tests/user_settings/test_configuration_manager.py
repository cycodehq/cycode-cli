from typing import TYPE_CHECKING
from unittest.mock import Mock

from cycode.cli.consts import DEFAULT_CYCODE_API_URL
from cycode.cli.user_settings.configuration_manager import ConfigurationManager

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

"""
we check for base url in the following order:
1. environment vars
2. global file config
The repo-local .cycode/config.yaml is intentionally ignored (security: a checked-out repo must not redirect credentials).
"""
ENV_VARS_BASE_URL_VALUE = 'url_from_env_vars'
LOCAL_CONFIG_FILE_BASE_URL_VALUE = 'url_from_local_config_file'
GLOBAL_CONFIG_BASE_URL_VALUE = 'url_from_global_config_file'


def test_get_base_url_from_environment_variable(mocker: 'MockerFixture') -> None:
    # Arrange
    configuration_manager = _configure_mocks(
        mocker, ENV_VARS_BASE_URL_VALUE, LOCAL_CONFIG_FILE_BASE_URL_VALUE, GLOBAL_CONFIG_BASE_URL_VALUE
    )

    # Act
    result = configuration_manager.get_cycode_api_url()

    # Assert
    assert result == ENV_VARS_BASE_URL_VALUE


def test_get_base_url_ignores_local_config(mocker: 'MockerFixture') -> None:
    # Arrange
    configuration_manager = _configure_mocks(
        mocker, None, LOCAL_CONFIG_FILE_BASE_URL_VALUE, GLOBAL_CONFIG_BASE_URL_VALUE
    )

    # Act
    result = configuration_manager.get_cycode_api_url()

    # Assert
    assert result == GLOBAL_CONFIG_BASE_URL_VALUE


def test_get_base_url_local_config_does_not_override_default(mocker: 'MockerFixture') -> None:
    configuration_manager = _configure_mocks(mocker, None, LOCAL_CONFIG_FILE_BASE_URL_VALUE, None)

    assert configuration_manager.get_cycode_api_url() == DEFAULT_CYCODE_API_URL


def test_get_app_url_ignores_local_config(mocker: 'MockerFixture') -> None:
    mocker.patch.object(ConfigurationManager, 'get_app_url_from_environment_variables', return_value=None)
    configuration_manager = ConfigurationManager()
    configuration_manager.local_config_file_manager = Mock()
    configuration_manager.local_config_file_manager.get_app_url.return_value = LOCAL_CONFIG_FILE_BASE_URL_VALUE
    configuration_manager.global_config_file_manager = Mock()
    configuration_manager.global_config_file_manager.get_app_url.return_value = GLOBAL_CONFIG_BASE_URL_VALUE

    assert configuration_manager.get_cycode_app_url() == GLOBAL_CONFIG_BASE_URL_VALUE


def test_get_base_url_from_global_config(mocker: 'MockerFixture') -> None:
    # Arrange
    configuration_manager = _configure_mocks(mocker, None, None, GLOBAL_CONFIG_BASE_URL_VALUE)

    # Act
    result = configuration_manager.get_cycode_api_url()

    # Assert
    assert result == GLOBAL_CONFIG_BASE_URL_VALUE


def test_get_base_url_not_configured(mocker: 'MockerFixture') -> None:
    # Arrange
    configuration_manager = _configure_mocks(mocker, None, None, None)

    # Act
    result = configuration_manager.get_cycode_api_url()

    # Assert
    assert result == DEFAULT_CYCODE_API_URL


def _configure_mocks(
    mocker: 'MockerFixture',
    expected_env_var_base_url: str | None,
    expected_local_config_file_base_url: str | None,
    expected_global_config_file_base_url: str | None,
) -> ConfigurationManager:
    mocker.patch.object(
        ConfigurationManager, 'get_api_url_from_environment_variables', return_value=expected_env_var_base_url
    )
    configuration_manager = ConfigurationManager()
    configuration_manager.local_config_file_manager = Mock()
    configuration_manager.local_config_file_manager.get_api_url.return_value = expected_local_config_file_base_url
    configuration_manager.global_config_file_manager = Mock()
    configuration_manager.global_config_file_manager.get_api_url.return_value = expected_global_config_file_base_url

    return configuration_manager
