from pathlib import Path
from types import SimpleNamespace

import pytest

from cycode.cli.utils import host_info

_SERIAL = 'C02XY1234567'
_IOREG_OUTPUT = """
  +-o Root  <class IORegistryEntry, id 1, retain 42>
      "IOPlatformSerialNumber" = "C02XY1234567"
"""


@pytest.fixture(autouse=True)
def _home_in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(Path, 'home', classmethod(lambda _cls: tmp_path))
    monkeypatch.setattr(host_info, '_LINUX_SAVED_SERIAL_PATH', str(tmp_path / 'saved-serial'))
    return tmp_path


def _cache_path(tmp_path: Path) -> Path:
    return tmp_path / '.cycode' / 'device-id'


class _ComCalls:
    def __init__(self) -> None:
        self.initialized = 0
        self.uninitialized = 0


def _install_fake_pywin32(
    monkeypatch: pytest.MonkeyPatch,
    serial: str | None = _SERIAL,
    get_object_error: Exception | None = None,
) -> _ComCalls:
    calls = _ComCalls()

    pythoncom = SimpleNamespace(
        CoInitialize=lambda: setattr(calls, 'initialized', calls.initialized + 1),
        CoUninitialize=lambda: setattr(calls, 'uninitialized', calls.uninitialized + 1),
    )

    class _Bios:
        SerialNumber = serial

    class _WmiService:
        def InstancesOf(self, class_name: str) -> list:  # noqa: N802 - mirrors the COM API
            assert class_name == 'Win32_BIOS'
            return [_Bios()]

    def get_object(moniker: str) -> _WmiService:
        assert moniker == 'winmgmts:'
        if get_object_error is not None:
            raise get_object_error
        return _WmiService()

    win32com_client = SimpleNamespace(GetObject=get_object)

    # host_info imports pywin32 at module level (guarded by sys.platform), so patch the bound names
    monkeypatch.setattr(host_info, 'pythoncom', pythoncom, raising=False)
    monkeypatch.setattr(host_info, 'win32com_client', win32com_client, raising=False)
    return calls


@pytest.fixture
def _windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(host_info.platform, 'system', lambda: 'Windows')


def test_cache_path_is_under_the_cycode_home_dir(tmp_path: Path) -> None:
    assert host_info._serial_number_cache_path() == _cache_path(tmp_path)


def test_cached_value_short_circuits_resolution(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _cache_path(tmp_path).parent.mkdir(parents=True)
    _cache_path(tmp_path).write_text('CACHED-ID', encoding='utf-8')

    def _fail() -> str:
        raise AssertionError('must not resolve when the cache is warm')

    monkeypatch.setattr(host_info, '_resolve_serial_number', _fail)

    assert host_info.get_serial_number() == 'CACHED-ID'


@pytest.mark.usefixtures('_windows')
def test_windows_reads_bios_serial_over_wmi_and_caches_it(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _install_fake_pywin32(monkeypatch)

    assert host_info.get_serial_number() == _SERIAL
    assert _cache_path(tmp_path).read_text(encoding='utf-8') == _SERIAL
    assert (calls.initialized, calls.uninitialized) == (1, 1)


@pytest.mark.usefixtures('_windows')
def test_windows_uninitializes_com_when_wmi_fails(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _install_fake_pywin32(monkeypatch, get_object_error=OSError('WMI is unavailable'))

    assert host_info.get_serial_number() is None
    assert (calls.initialized, calls.uninitialized) == (1, 1)
    assert not _cache_path(tmp_path).exists()


@pytest.mark.usefixtures('_windows')
def test_windows_blank_serial_is_none_and_not_cached(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _install_fake_pywin32(monkeypatch, serial='   ')

    assert host_info.get_serial_number() is None
    assert not _cache_path(tmp_path).exists()


@pytest.mark.usefixtures('_windows')
def test_windows_without_pywin32_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(host_info, 'pythoncom', None, raising=False)
    monkeypatch.setattr(host_info, 'win32com_client', None, raising=False)

    assert host_info.get_serial_number() is None


def test_macos_serial_number_is_parsed_from_ioreg(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(host_info.platform, 'system', lambda: 'Darwin')
    monkeypatch.setattr(host_info, '_run', lambda *_args, **_kwargs: _IOREG_OUTPUT)

    assert host_info.get_serial_number() == _SERIAL


@pytest.mark.parametrize(
    ('system', 'names', 'expected'),
    [
        pytest.param('Darwin', {'ComputerName': 'Dana Mac', 'LocalHostName': 'Danas-Mac'}, 'Dana Mac', id='both'),
        pytest.param('Darwin', {'LocalHostName': 'Danas-Mac'}, 'Danas-Mac', id='no computer name'),
        pytest.param('Darwin', {}, 'mac.lan', id='neither'),
        pytest.param('Linux', {'ComputerName': 'Dana Mac'}, 'mac.lan', id='read on macOS alone'),
    ],
)
def test_hostname_prefers_the_name_a_mac_keeps(
    monkeypatch: pytest.MonkeyPatch, system: str, names: dict[str, str], expected: str
) -> None:
    def run(command: list, **_: object) -> SimpleNamespace:
        assert command[:2] == ['/usr/sbin/scutil', '--get']
        return SimpleNamespace(stdout=f'{names[command[2]]}\n' if command[2] in names else '')

    monkeypatch.setattr(host_info.platform, 'system', lambda: system)
    monkeypatch.setattr(host_info.subprocess, 'run', run)
    monkeypatch.setattr(host_info.socket, 'gethostname', lambda: 'mac.lan')

    assert host_info.get_hostname() == expected


_MACHINE_ID = '0123456789abcdef0123456789abcdef'
_HASHED_MACHINE_ID = '97e3190fee36f68a3d6315585f9b0e92'


@pytest.mark.parametrize(
    ('etc', 'dbus', 'expected'),
    [
        pytest.param(_MACHINE_ID, None, _HASHED_MACHINE_ID, id='hashed'),
        pytest.param(f' {_MACHINE_ID.upper()}\n', None, _HASHED_MACHINE_ID, id='trimmed and lower-cased'),
        pytest.param(None, f'{_MACHINE_ID}\n', _HASHED_MACHINE_ID, id='second file when no first'),
        pytest.param('\n', _MACHINE_ID, _HASHED_MACHINE_ID, id='second file when first empty'),
        pytest.param(_MACHINE_ID, 'f' * 32, _HASHED_MACHINE_ID, id='first file wins'),
        pytest.param('uninitialized\n', _MACHINE_ID, None, id='unset image'),
        pytest.param('0' * 32, None, None, id='all zeros'),
        pytest.param(_MACHINE_ID[:31], None, None, id='too short'),
        pytest.param(f'{_MACHINE_ID}0', None, None, id='too long'),
        pytest.param(f'{_MACHINE_ID}\n{_MACHINE_ID}', None, None, id='two lines'),
        pytest.param(f'{_MACHINE_ID[:31]}g', None, None, id='not hex'),
        pytest.param(None, None, None, id='neither file'),
    ],
)
def test_linux_hashes_the_machine_id_and_caches_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, etc: str | None, dbus: str | None, expected: str | None
) -> None:
    paths = (tmp_path / 'etc-machine-id', tmp_path / 'dbus-machine-id')
    for path, content in zip(paths, (etc, dbus), strict=True):
        if content is not None:
            path.write_text(content, encoding='utf-8')
    monkeypatch.setattr(host_info.platform, 'system', lambda: 'Linux')
    monkeypatch.setattr(host_info, '_LINUX_MACHINE_ID_PATHS', tuple(map(str, paths)))

    assert host_info.get_serial_number() == expected
    assert _cache_path(tmp_path).exists() == (expected is not None)


@pytest.mark.parametrize(
    ('system', 'saved', 'cached', 'expected'),
    [
        pytest.param('Linux', f'{_SERIAL}\n', _HASHED_MACHINE_ID, _SERIAL, id='saved serial replaces the cache'),
        pytest.param('Linux', f'{_SERIAL}\n', None, _SERIAL, id='saved serial and no cache'),
        pytest.param('Linux', 'Default string\n', None, _HASHED_MACHINE_ID, id='placeholder'),
        pytest.param('Linux', ' \n', None, _HASHED_MACHINE_ID, id='empty'),
        pytest.param('Linux', '0\n', 'CACHED-ID', 'CACHED-ID', id='placeholder keeps the cache'),
        pytest.param('Linux', None, 'CACHED-ID', 'CACHED-ID', id='no saved serial'),
        pytest.param('Darwin', f'{_SERIAL}\n', 'CACHED-ID', 'CACHED-ID', id='read on Linux alone'),
    ],
)
def test_serial_number_saved_by_root_comes_first(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, system: str, saved: str | None, cached: str | None, expected: str
) -> None:
    machine_id_path = tmp_path / 'machine-id'
    for path, content in ((machine_id_path, _MACHINE_ID), (tmp_path / 'saved-serial', saved)):
        if content is not None:
            path.write_text(content, encoding='utf-8')
    if cached is not None:
        host_info._write_serial_number_cache(cached)
    monkeypatch.setattr(host_info.platform, 'system', lambda: system)
    monkeypatch.setattr(host_info, '_LINUX_MACHINE_ID_PATHS', (str(machine_id_path),))

    assert host_info.get_serial_number() == expected
    assert _cache_path(tmp_path).read_text(encoding='utf-8') == expected
