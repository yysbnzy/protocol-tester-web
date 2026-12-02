# -*- coding: utf-8 -*-
"""EXE 文件名的版本号解析与构建参数回归测试。"""

import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import build_exe
import build_versioning
from build_versioning import executable_stem, normalize_version, resolve_version


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_normalize_version_and_executable_name():
    assert normalize_version('3.1.4') == 'v3.1.4'
    assert normalize_version('v3.1.4-beta.1') == 'v3.1.4-beta.1'
    assert executable_stem('3.1.4') == 'ProtocolTester-v3.1.4'


@pytest.mark.parametrize('version', ['', '../3.1.4', 'v3.1', 'v3.01.4', 'v3.1.4/test', 'release'])
def test_invalid_version_is_rejected(version):
    with pytest.raises(ValueError):
        normalize_version(version)


def test_version_priority(monkeypatch, tmp_path):
    version_file = tmp_path / 'VERSION'
    version_file.write_text('v3.1.4\n', encoding='utf-8')
    monkeypatch.setattr(build_versioning, 'VERSION_FILE', version_file)
    monkeypatch.delenv('APP_VERSION', raising=False)
    assert resolve_version() == 'v3.1.4'

    monkeypatch.setenv('APP_VERSION', '3.1.5')
    assert resolve_version() == 'v3.1.5'
    assert resolve_version('3.1.6') == 'v3.1.6'


def test_pyinstaller_command_uses_versioned_name(monkeypatch, tmp_path):
    monkeypatch.setattr(build_exe, 'PROJECT_ROOT', str(tmp_path))
    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(build_exe.subprocess, 'run', run)

    assert build_exe.build_exe('3.1.4') is True
    command = run.call_args.args[0]
    assert command[command.index('--name') + 1] == 'ProtocolTester-v3.1.4'
    assert not (tmp_path / 'run_app.py').exists()


def test_spec_builder_writes_versioned_name(tmp_path):
    for filename in ('build.py', 'build_versioning.py', 'VERSION'):
        shutil.copy2(PROJECT_ROOT / filename, tmp_path / filename)

    result = subprocess.run(
        [sys.executable, str(tmp_path / 'build.py'), '--version', '3.1.4'],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    spec = (tmp_path / 'ProtocolTester.spec').read_text(encoding='utf-8')
    assert "name='ProtocolTester-v3.1.4'" in spec
    assert '输出位置: dist/ProtocolTester-v3.1.4.exe' in result.stdout


def test_check_output_uses_versioned_name(monkeypatch, tmp_path):
    dist_dir = tmp_path / 'dist'
    dist_dir.mkdir()
    expected = dist_dir / 'ProtocolTester-v3.1.4.exe'
    expected.write_bytes(b'test')
    monkeypatch.setattr(build_exe, 'DIST_DIR', str(dist_dir))
    assert build_exe.check_output('3.1.4') == str(expected)
