"""cjc/patch_pipeline.py - 补丁管线模块 (拆分阶段3: 叶模块 re-export 売)

机械拆分后本文件仅保留 re-export, 下游引用不变:
  - scripts/cjc/finish.py `from .patch_pipeline import backup_source, generate_patches, list_patches`
  - scripts/cjc/rollback.py `from .patch_pipeline import _get_backup_dir`
  - scripts/cjc/kb_quality.py `from .patch_pipeline import _next_patch_number as _next_id`
  - scripts/cjc/steps/step1_register.py `from ..patch_pipeline import backup_source, apply_patches, check_patches`
  - cjc-run.py `from cjc.patch_pipeline import cmd_refresh_patch`
  - tests/test_patch_pipeline.py `from cjc.patch_pipeline import _get_patches_dir, PATCHES_DIRNAME, _compute_sha256 等`
真实定义迁移到:
  - patch_pipeline_core.py: _get_patches_dir/_get_backup_dir/_load_patch_index/
                           _save_patch_index/_next_patch_number
                           (+ PATCHES_DIRNAME/BACKUP_DIRNAME/PATCH_INDEX_FILE 常量 +
                            _compute_sha256 透传 security)
  - patch_pipeline_cli.py: backup_source/generate_patches/apply_patches/check_patches/
                          list_patches/detect_patch_conflicts/cmd_patch_conflicts/cmd_refresh_patch
"""
from .patch_pipeline_core import (
    _get_patches_dir, _get_backup_dir, _load_patch_index, _save_patch_index,
    _next_patch_number, _compute_sha256,
    PATCHES_DIRNAME, BACKUP_DIRNAME, PATCH_INDEX_FILE,
)
# 透传顶部 import 的 config 常量 (rollback/regression 测试 monkeypatch 设壳上)
from .config import ARCHIVES_DIR, BUILD_CONTEXT_DIR
from .patch_pipeline_cli import (
    backup_source, generate_patches, apply_patches, check_patches,
    list_patches, detect_patch_conflicts, cmd_patch_conflicts, cmd_refresh_patch,
)
