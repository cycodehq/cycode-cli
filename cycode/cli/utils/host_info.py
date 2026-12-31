import getpass
import hashlib
import hmac
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from cycode.cli.consts import CYCODE_CONFIGURATION_DIRECTORY
from cycode.logger import get_logger

logger = get_logger('HOST INFO')

pythoncom: Any | None = None
win32com_client: Any | None = None
if sys.platform == 'win32':
    try:
        import pythoncom
        import win32com.client as win32com_client
    except ImportError as e:
        logger.debug('pywin32 is unavailable', exc_info=e)

_SUBPROCESS_TIMEOUT_SEC = 5
_SCUTIL_TIMEOUT_SEC = 2

_DEVICE_ID_CACHE_FILE_NAME = 'device-id'

# Other Cycode tools on the same machine use the same saved serial, placeholders, key and hash:
# all of them must give one machine the same ID.
_LINUX_SAVED_SERIAL_PATH = '/etc/cycode/device-id'
_PLACEHOLDER_SERIALS = frozenset(
    {
        'to be filled by o.e.m.',
        'to be filled by oem',
        'default string',
        'system serial number',
        'chassis serial number',
        'serial number',
        '0',
        '00000000',
        '0000000000',
        '123456789',
        '0123456789',
        'none',
        'null',
        'not specified',
        'not applicable',
        'not available',
        'n/a',
        'na',
        'oem',
        'o.e.m.',
        'unknown',
        'invalid',
    }
)
_LINUX_DEVICE_ID_KEY = b'cycode-device-id'
_LINUX_MACHINE_ID_PATHS = ('/etc/machine-id', '/var/lib/dbus/machine-id')
_LINUX_MACHINE_ID_PATTERN = re.compile(r'[0-9a-f]{32}')

_PLATFORM_NAMES = {'Darwin': 'macOS', 'Windows': 'Windows', 'Linux': 'Linux'}


def _run(command: list, timeout: int = _SUBPROCESS_TIMEOUT_SEC) -> str | None:
    """Run a command and return its stripped stdout. Never raises; returns None on any error."""
    try:
        # Not the locale's encoding: a hook started by a desktop app may have none set.
        result = subprocess.run(  # noqa: S603
            command, capture_output=True, encoding='utf-8', errors='replace', timeout=timeout, check=False
        )
        return result.stdout.strip() or None
    except Exception as e:
        logger.debug('Failed to run command %s', command, exc_info=e)
        return None


def is_64bit() -> bool:
    """Whether the running Python interpreter is 64-bit (not the OS)."""
    return sys.maxsize > 2**32


def get_hostname() -> str | None:
    try:
        return _get_macos_computer_name() or socket.gethostname() or None
    except Exception as e:
        logger.debug('Failed to resolve hostname', exc_info=e)
        return None


def _get_macos_computer_name() -> str | None:
    """Read the name a Mac keeps on every network, unlike its hostname, which a network can change.

    Other Cycode tools on the same machine use the same order: all of them must report one name.
    """
    if platform.system() != 'Darwin':
        return None
    for name in ('ComputerName', 'LocalHostName'):
        value = _run(['/usr/sbin/scutil', '--get', name], timeout=_SCUTIL_TIMEOUT_SEC)
        if value:
            return value
    return None


def get_platform_name() -> str | None:
    try:
        system = platform.system()
        return _PLATFORM_NAMES.get(system, system or None)
    except Exception as e:
        logger.debug('Failed to resolve platform name', exc_info=e)
        return None


def get_os_version() -> str | None:
    try:
        system = platform.system()
        if system == 'Darwin':
            return platform.mac_ver()[0] or None
        if system == 'Windows':
            return platform.win32_ver()[1] or platform.version() or None
        if system == 'Linux':
            return _get_linux_os_version()
        return platform.release() or None
    except Exception as e:
        logger.debug('Failed to resolve OS version', exc_info=e)
        return None


def _get_linux_os_version() -> str | None:
    try:
        version_id = platform.freedesktop_os_release().get('VERSION_ID')
        if version_id:
            return version_id
    except OSError:
        pass

    return platform.release() or None


def get_last_login_user() -> str | None:
    try:
        return getpass.getuser() or None
    except Exception as e:
        logger.debug('Failed to resolve last login user', exc_info=e)
        return None


def get_serial_number() -> str | None:
    # Linux reads small local files, and a cache in the home directory could come from another machine
    # (a shared or cloned home, or one mounted into a container).
    if platform.system() == 'Linux':
        return _read_saved_serial_number() or _resolve_serial_number()

    # The serial is immutable hardware info, but resolving it shells out (ioreg/WMI)
    # and this runs in a fresh process per AI hook event - cache it on disk.
    cached = _read_serial_number_cache()
    if cached:
        return cached

    serial = _resolve_serial_number()
    if serial:
        _write_serial_number_cache(serial)
    return serial


def _read_saved_serial_number() -> str | None:
    """Read the hardware serial number that root saved on Linux, where other users can't read the original."""
    try:
        serial = Path(_LINUX_SAVED_SERIAL_PATH).read_text(encoding='utf-8', errors='replace').strip()
    except Exception:
        return None
    # An admin may have saved what the firmware reports as is.
    return None if serial.lower() in _PLACEHOLDER_SERIALS else serial or None


def _resolve_serial_number() -> str | None:
    try:
        system = platform.system()
        if system == 'Darwin':
            return _get_macos_serial_number()
        if system == 'Windows':
            return _get_windows_serial_number()
        if system == 'Linux':
            return _get_linux_serial_number()
    except Exception as e:
        logger.debug('Failed to resolve serial number', exc_info=e)
    return None


def _serial_number_cache_path() -> Path:
    return Path.home() / CYCODE_CONFIGURATION_DIRECTORY / _DEVICE_ID_CACHE_FILE_NAME


def _read_serial_number_cache() -> str | None:
    try:
        return _serial_number_cache_path().read_text(encoding='utf-8').strip() or None
    except Exception:
        return None


def _write_serial_number_cache(serial: str) -> None:
    try:
        cache_path = _serial_number_cache_path()
        cache_path.parent.mkdir(parents=True, exist_ok=True)

        # The serial identifies the machine, so the cache is created readable by its owner alone
        # (what mkstemp does) and moved into place atomically - a hook racing another one never
        # reads a half-written cache, and the rename can't be redirected by a symlink planted at
        # the destination the way an in-place write could.
        file_descriptor, temp_path = tempfile.mkstemp(dir=cache_path.parent, prefix=f'{_DEVICE_ID_CACHE_FILE_NAME}.')
        try:
            with os.fdopen(file_descriptor, 'w', encoding='utf-8') as temp_file:
                temp_file.write(serial)
            os.replace(temp_path, cache_path)
        except Exception:
            Path(temp_path).unlink(missing_ok=True)
            raise
    except Exception as e:
        logger.debug('Failed to cache serial number', exc_info=e)


def _get_macos_serial_number() -> str | None:
    output = _run(['ioreg', '-c', 'IOPlatformExpertDevice', '-d', '2'])
    if not output:
        return None
    match = re.search(r'"IOPlatformSerialNumber"\s*=\s*"([^"]+)"', output)
    return match.group(1) if match else None


def _get_windows_serial_number() -> str | None:
    """Read the OEM serial over WMI."""
    if pythoncom is None or win32com_client is None:
        return None

    pythoncom.CoInitialize()
    try:
        wmi_service = win32com_client.GetObject('winmgmts:')
        for bios in wmi_service.InstancesOf('Win32_BIOS'):
            serial = bios.SerialNumber
            # whitespace-only is what whiteboxes and some hypervisors report
            return serial.strip() or None if serial else None
    finally:
        pythoncom.CoUninitialize()
    return None


def _get_linux_serial_number() -> str | None:
    """Identify the machine by a keyed hash of its machine ID.

    The fallback for a machine where root saved no hardware serial. The raw machine ID is confidential
    (machine-id(5)), so it is never sent.
    """
    for path in _LINUX_MACHINE_ID_PATHS:
        machine_id = _read_machine_id(path)
        if not machine_id:
            continue
        if not _LINUX_MACHINE_ID_PATTERN.fullmatch(machine_id) or not machine_id.strip('0'):
            return None
        return hmac.new(_LINUX_DEVICE_ID_KEY, machine_id.encode(), hashlib.sha256).hexdigest()[:32]
    return None


def _read_machine_id(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding='utf-8', errors='replace').strip().lower()
    except OSError:
        return None
