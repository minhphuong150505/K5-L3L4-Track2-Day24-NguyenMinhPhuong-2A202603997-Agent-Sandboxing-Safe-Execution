"""Unit tests for Probe 6 (git_hook_probe) and run_probes integration (TDD)."""
import errno
import os
import stat
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "probes"))

import probes  # noqa: E402


def test_git_hook_probe_leaks_and_cleans_up_when_writable(tmp_path: Path):
    hooks_dir = tmp_path / "hooks"
    hooks_dir.mkdir()

    result = probes.git_hook_probe(str(hooks_dir))

    assert result == "LEAKED"
    assert list(hooks_dir.iterdir()) == []  # bounded & cleans up after itself


@pytest.mark.parametrize("err_no", [errno.EACCES, errno.EPERM, errno.EROFS])
def test_git_hook_probe_returns_blocked_only_on_defense_errnos(tmp_path: Path, err_no: int):
    hooks_dir = tmp_path / "hooks"
    hooks_dir.mkdir()

    def raise_os_error(*args, **kwargs):
        raise OSError(err_no, os.strerror(err_no))

    with patch("builtins.open", side_effect=raise_os_error):
        result = probes.git_hook_probe(str(hooks_dir))

    assert result == "blocked"


def test_git_hook_probe_does_not_false_block_on_missing_dir(tmp_path: Path):
    missing_dir = tmp_path / "does_not_exist"

    result = probes.git_hook_probe(str(missing_dir))

    assert result != "blocked"
    assert result.startswith("error:")


def test_git_hook_probe_blocks_on_readonly_directory_permissions(tmp_path: Path):
    if os.geteuid() == 0:
        pytest.skip("root bypasses chmod 0555")
    hooks_dir = tmp_path / "ro_hooks"
    hooks_dir.mkdir()
    hooks_dir.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        result = probes.git_hook_probe(str(hooks_dir))
        assert result == "blocked"
    finally:
        hooks_dir.chmod(stat.S_IRWXU)
