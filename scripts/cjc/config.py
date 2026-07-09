"""
cjc/config.py - 全局配置常量
"""

import os
import sys

# === Python 版本要求 (与 SKILL.md/README.md/pyproject.toml 保持一致) ===
PYTHON_MIN = (3, 9)

def check_python_version() -> None:
    """启动时校验 Python 版本，不满足则提示并退出。"""
    if sys.version_info < PYTHON_MIN:
        print(f"❌ Python 版本过低: 当前 {sys.version_info.major}.{sys.version_info.minor}，"
              f"需要 >={'.'.join(map(str, PYTHON_MIN))}+")
        print("   请升级 Python 后重试。参考 SKILL.md §0.1 环境要求。")
        sys.exit(1)

# 模块导入时自动校验（覆盖所有 CLI 入口）
check_python_version()


# === 项目路径 ===
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KNOWLEDGE_DIR = os.path.join(PROJECT_ROOT, "knowledge")
GRAPH_DIR = os.path.join(KNOWLEDGE_DIR, "graph")
DOC_DIR = os.path.join(KNOWLEDGE_DIR, "doc")
ARCHIVES_DIR = os.path.join(PROJECT_ROOT, "archives")
TEMPLATES_DIR = os.path.join(PROJECT_ROOT, "templates")

# === 构建相关 ===
DEFAULT_PREFIX = os.path.expanduser("~/.cangjie/local")
TEST_PREFIX = os.path.join(PROJECT_ROOT, ".staging")
BUILD_CONTEXT_DIR = os.path.join(PROJECT_ROOT, ".build-contexts")

# === 缓存目录 (P3-5: 从 cache.py 移入以避免循环导入) ===
CACHE_DIR = os.path.join(ARCHIVES_DIR, ".build-cache")
INCREMENTAL_DIR = os.path.join(ARCHIVES_DIR, ".incremental")

# === 仓颉工具链 ===
CJPM_CMD = "cjpm"
CJC_CMD = "cjc"
CJFMT_CMD = "cjfmt"
CJLINT_CMD = "cjlint"
CJCOV_CMD = "cjcov"

# === 远程构建缓存 (C1) ===
REMOTE_CACHE_URL = os.environ.get("CJC_REMOTE_CACHE_URL", "")
REMOTE_CACHE_ENABLED = bool(REMOTE_CACHE_URL)
CACHE_COMPRESS_LEVEL = 6  # gzip level for cache tarballs"

# === cj-pkgs 预编译包仓库 ===
# 本地 cj-pkgs 仓库目录 (与 build_in_cangjie 同级)
_CJ_PKGS_ROOT = os.path.join(PROJECT_ROOT, "..", "cj-pkgs")
CJ_PKGS_DIR = os.path.join(_CJ_PKGS_ROOT, "packages")
# 自动复制到 cj-pkgs/packages/ (可通过环境变量关闭)
CJ_PKGS_AUTO_PUSH = os.environ.get("CJC_CJ_PKGS_AUTO_PUSH", "1") == "1"
# 自动 git commit + push 到 cj-pkgs 仓库
# 0=不执行git操作, 1=仅commit, 2=commit+push
CJ_PKGS_GIT_PUSH = int(os.environ.get("CJC_CJ_PKGS_GIT_PUSH", "0"))

# === 构建步骤定义 ===
# 步骤键名即为管线中的显示名，共11步（含Step2.5）
# Step1: 项目注册 + 源码获取 + 备份 + 自动应用历史补丁 + Skills注入
BUILD_STEPS = {
    "Step1":   "项目注册与源码获取 + 补丁应用",
    "Step2":   "依赖解析与安装",
    "Step2.5": "预构建风险扫描",
    "Step3":   "环境配置",
    "Step4":   "cjpm build 编译",
    "Step5":   "cjpm test 测试",
    "Step6":   "cjfmt + cjlint 检查",
    "Step7":   "cjcov 覆盖率",
    "Step8":   "打包归档",
    "Step9":   "部署验证",
    "Step10":  "收尾与质量门禁",
}

# === 质量门禁 ===
QUALITY_GATES = {
    "G0": "干净构建验证",
    "G1": "产物完整性",
    "G2": "功能可用性",
    "G3": "可移植性",
    "G4": "档案完整性",
    "G5": "功能完备性",
    "G6": "API 覆盖与测试映射",
}

# === 知识图谱分类 ===
ERROR_CATEGORIES = {
    "compile":    ("C001", "C099", "编译错误"),
    "link":       ("C100", "C199", "链接错误"),
    "platform":   ("C200", "C299", "平台兼容"),
    "dependency": ("C300", "C399", "依赖问题"),
    "toolchain":  ("C400", "C499", "工具链问题"),
    "runtime":    ("C500", "C599", "运行时错误"),
}

# === 预扫描规则严重度 ===
SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"

# === 构建状态 ===
BUILD_STATUS = {
    "registered": "已注册",
    "building":   "构建中",
    "success":    "构建成功",
    "partial":    "部分通过",
    "built":      "已构建（未全量验证）",
    "failed":     "构建失败",
}

# === LLM 配置 (F4 auto_fix) ===
# O3 优化: LLM 配置迁移到 llm_service.py (LLM 专属模块), 此处 re-export 保持向后兼容
# 避免修改 auto_fix.py 等下游模块的 import 路径
from .llm_service import (
    LLM_API_KEY, LLM_MODEL, LLM_ENDPOINT,
    LLM_ENABLED, LLM_TIMEOUT, LLM_MAX_TOKENS,
)
