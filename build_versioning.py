# -*- coding: utf-8 -*-
"""EXE 构建版本号解析与文件命名。"""

import os
import re
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent
VERSION_FILE = PROJECT_ROOT / 'VERSION'
_VERSION_PATTERN = re.compile(
    r'v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)'
    r'(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?'
)


def normalize_version(value):
    """将 3.1.4 规范为 v3.1.4，并拒绝不安全或非法的版本号。"""
    raw_version = str(value or '').strip()
    if not raw_version:
        raise ValueError('版本号不能为空，请修改 VERSION 或通过 --version 指定')
    version = raw_version if raw_version.startswith('v') else f'v{raw_version}'
    if not _VERSION_PATTERN.fullmatch(version):
        raise ValueError(
            f'非法版本号：{raw_version}；应使用 v3.1.4、3.1.4 或 v3.1.4-beta.1 格式'
        )
    return version


def resolve_version(cli_version=None):
    """版本号优先级：命令行参数 > APP_VERSION 环境变量 > VERSION 文件。"""
    version = cli_version or os.environ.get('APP_VERSION')
    if version is None:
        try:
            version = VERSION_FILE.read_text(encoding='utf-8').strip()
        except FileNotFoundError as exc:
            raise ValueError('未找到 VERSION 文件，请创建该文件或通过 --version 指定版本号') from exc
    return normalize_version(version)


def executable_stem(version):
    """返回不带扩展名的 EXE 文件名。"""
    return f'ProtocolTester-{normalize_version(version)}'
