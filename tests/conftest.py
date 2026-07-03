"""tests/conftest.py — 共享测试夹具"""
import os
import sys
import tempfile
import pytest

# 确保 build_in_cangjie/scripts/ 在 Python Path 中
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.config import (
    BUILD_STEPS, ARCHIVES_DIR, GRAPH_DIR, DOC_DIR, BUILD_CONTEXT_DIR,
    PROJECT_ROOT, CJPM_CMD, CJC_CMD, CJFMT_CMD, CJLINT_CMD, CJCOV_CMD,
    QUALITY_GATES, SEVERITY_ERROR, SEVERITY_WARNING
)


@pytest.fixture
def temp_dir():
    """临时目录"""
    with tempfile.TemporaryDirectory() as d:
        yield d


@pytest.fixture
def sample_manifest():
    """示例 manifest"""
    return {
        "version": "1.0.0",
        "cangjie_version": "1.0.5",
        "build_status": "registered",
        "build_config": {
            "model": "test",
            "platform": "macos",
            "src_dir": "/tmp/test-src",
            "work_dir": "/tmp/test-work",
        },
        "quality_gates": {"G0": "pass", "G1": "pass", "G2": "pass", "G3": "pass", "G4": "pass"},
        "dependencies": [],
    }


@pytest.fixture
def sample_ctx(sample_manifest):
    """示例构建上下文"""
    return {
        "project_id": "test/project",
        "version": "1.0.0",
        "project_path": "/tmp/test-project",
        "ver_path": "/tmp/test-project/1.0.0",
        "manifest": sample_manifest,
        "manifest_path": "/tmp/test-project/1.0.0/manifest.yaml",
        "src_dir": "/tmp/test-src",
        "repo_url": "",
        "start_time": 0,
        "step_durations": {},
    }
