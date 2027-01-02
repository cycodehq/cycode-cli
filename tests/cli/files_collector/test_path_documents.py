from pathlib import Path
from unittest.mock import MagicMock

import pytest

from cycode.cli import consts
from cycode.cli.files_collector.path_documents import get_relevant_documents


@pytest.fixture
def scan_root(tmp_path: Path) -> Path:
    root = tmp_path / 'repo'
    root.mkdir()
    (root / 'app.py').write_text('in-repo')
    (tmp_path / 'outside.py').write_text('outside')
    # shares a name prefix with the scan root
    (tmp_path / 'repo-sibling').mkdir()
    (tmp_path / 'repo-sibling' / 'sibling.py').write_text('sibling')
    return root


def _symlink(link: Path, target: str) -> None:
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip('Symlinks are not supported on this machine')


def _collect(path: Path) -> dict[str, str]:
    documents = get_relevant_documents(MagicMock(), MagicMock(), consts.SAST_SCAN_TYPE, (str(path),))
    return {Path(document.path).name: document.content for document in documents}


@pytest.mark.parametrize('target', ['../outside.py', '../repo-sibling/sibling.py'])
def test_symlink_outside_of_scanned_path_is_skipped(scan_root: Path, target: str) -> None:
    _symlink(scan_root / 'config.py', target)
    assert _collect(scan_root) == {'app.py': 'in-repo'}


def test_chained_symlink_outside_of_scanned_path_is_skipped(scan_root: Path) -> None:
    _symlink(scan_root / 'first.py', '../outside.py')
    _symlink(scan_root / 'second.py', 'first.py')
    assert _collect(scan_root) == {'app.py': 'in-repo'}


def test_symlink_inside_of_scanned_path_is_collected(scan_root: Path) -> None:
    _symlink(scan_root / 'link.py', 'app.py')
    assert _collect(scan_root) == {'app.py': 'in-repo', 'link.py': 'in-repo'}


def test_scanned_path_that_is_a_symlink_is_collected(scan_root: Path, tmp_path: Path) -> None:
    _symlink(tmp_path / 'linked-repo', 'repo')
    _symlink(scan_root / 'link.py', 'app.py')
    assert _collect(tmp_path / 'linked-repo') == {'app.py': 'in-repo', 'link.py': 'in-repo'}
