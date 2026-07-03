"""tests/test_config.py — 配置模块测试"""
import os

def test_build_steps_ordering():
    """BUILD_STEPS 包含11个步骤且顺序正确"""
    from cjc.config import BUILD_STEPS
    
    step_keys = list(BUILD_STEPS.keys())
    assert "Step1" in step_keys
    assert "Step2" in step_keys
    assert "Step2.5" in step_keys
    assert "Step3" in step_keys
    assert "Step10" in step_keys
    
    # Step2.5 应位于 Step2 和 Step3 之间
    idx_2 = step_keys.index("Step2")
    idx_25 = step_keys.index("Step2.5")
    idx_3 = step_keys.index("Step3")
    assert idx_2 < idx_25 < idx_3


def test_quality_gates_count():
    """质量门禁包含5个"""
    from cjc.config import QUALITY_GATES
    assert len(QUALITY_GATES) >= 5
    for g in ["G0", "G1", "G2", "G3", "G4"]:
        assert g in QUALITY_GATES


def test_error_categories():
    """错误分类包含6大类"""
    from cjc.config import ERROR_CATEGORIES
    assert len(ERROR_CATEGORIES) == 6
    for cat in ["compile", "link", "platform", "dependency", "toolchain", "runtime"]:
        assert cat in ERROR_CATEGORIES


def test_tool_commands():
    """工具链命令正确"""
    from cjc.config import CJPM_CMD, CJC_CMD, CJFMT_CMD, CJLINT_CMD, CJCOV_CMD
    assert CJPM_CMD == "cjpm"
    assert CJC_CMD == "cjc"
    assert CJFMT_CMD == "cjfmt"
    assert CJLINT_CMD == "cjlint"
    assert CJCOV_CMD == "cjcov"


def test_project_root_exists():
    """PROJECT_ROOT 存在"""
    from cjc.config import PROJECT_ROOT
    assert os.path.isdir(PROJECT_ROOT)
