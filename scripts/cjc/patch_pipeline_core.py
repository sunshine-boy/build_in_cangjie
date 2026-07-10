"""cjc/patch_pipeline_core.py — 补丁管线: 常量+辅助 (拆分阶段3: 自 patch_pipeline.py 拆出)"""
import os
from .config import ARCHIVES_DIR, BUILD_CONTEXT_DIR
from .utils import print_status, timestamp, log_json
from .io_helpers import load_yaml, save_yaml, save_text, load_text
from .registry import _resolve_project_path

# === 常量 ===
PATCHES_DIRNAME = "patches"
BACKUP_DIRNAME = ".cj_patch_backup"
PATCH_INDEX_FILE = "_index.yaml"

# N1 下沉: _compute_sha256 统一到 security.py (三副本消除)
from .security import _compute_sha256


def _get_patches_dir(project_path, version: str) -> None:
    """获取补丁目录路径"""
    ver_path = os.path.join(project_path, version)
    patches_dir = os.path.join(ver_path, PATCHES_DIRNAME)
    os.makedirs(patches_dir, exist_ok=True)
    return patches_dir


def _get_backup_dir(project_path, version: str) -> None:
    """获取备份目录路径（用于构建前的源码备份）"""
    ver_path = os.path.join(project_path, version)
    backup_dir = os.path.join(ver_path, BACKUP_DIRNAME)
    return backup_dir


def _load_patch_index(patches_dir):
    """加载补丁索引文件"""
    index_path = os.path.join(patches_dir, PATCH_INDEX_FILE)
    if os.path.exists(index_path):
        return load_yaml(index_path)
    return {"patches": [], "created_at": timestamp(), "updated_at": timestamp()}


def _save_patch_index(patches_dir, index):
    """保存补丁索引文件"""
    index["updated_at"] = timestamp()
    save_yaml(os.path.join(patches_dir, PATCH_INDEX_FILE), index)


def _next_patch_number(patches_dir):
    """生成下一个补丁序号"""
    existing = [f for f in os.listdir(patches_dir)
                if f.endswith(".patch") and f[0].isdigit()]
    if not existing:
        return 1
    numbers = []
    for f in existing:
        try:
            num = int(f.split("-", 1)[0])
            numbers.append(num)
        except (ValueError, IndexError):
            continue
    return (max(numbers) + 1) if numbers else 1
