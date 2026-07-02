"""
cjc/engine.py - 五阶段错误匹配引擎 (Phase 1 兼容包装)
=====================================================
已由 engine_v2.py (Phase 2) 替代核心实现。
本模块保留为兼容包装，将所有公共 API 委托给 engine_v2。

保留原因：
  - driver.py 中 Step 4 的 import: `from .engine import match_error`
  - knowledge.py 中 `from .engine import _load_index`
  - 其他模块对 `_load_index()` 的引用

用法: cjc-run.py engine "<error message>"   (已路由到 engine_v2)
      cjc-run.py engine-v1 "<error message>" (本模块)
"""

import sys

from .utils import print_status, format_step

# 公共 API 全部委托给 engine_v2
from .engine_v2 import (
    _load_index,           # 给 knowledge.py / summary.py / agent_runner.py 用
    match_error_v2 as match_error,  # 给 driver.py Step 4 用 (兼容旧接口)
)


def cmd_engine(args):
    """CLI 入口: cjc-run.py engine-v1 "<error message>"
    
    注意: 默认 engine 命令已路由到 engine_v2，本入口通过 engine-v1 调用。
    """
    if not args:
        print("用法: cjc-run.py engine-v1 \"<error message>\"")
        sys.exit(1)
    
    error_msg = " ".join(args)
    
    print(format_step("五阶段错误匹配引擎 (Phase 1 兼容模式)"))
    print_status(f"输入错误: {error_msg[:100]}...", "INFO")
    
    matches = match_error(error_msg)
    
    if not matches:
        print_status("未找到匹配的知识图谱条目", "WARN")
        print("  建议: 使用 'cjc-run.py graph add --draft' 添加新条目")
        return
    
    print(f"\n  找到 {len(matches)} 条匹配:\n")
    for i, m in enumerate(matches):
        print(f"  [{i + 1}] {m['id']} — {m.get('title', '')}")
        print(f"      匹配度: {m.get('score', 0):.3f} | 置信度: {m.get('confidence', 'medium')}")
        if m.get("root_cause"):
            print(f"      根因: {m['root_cause'][:200]}")
        if m.get("solution"):
            print(f"      方案: {m['solution'][:200]}")
        if m.get("verify"):
            print(f"      验证: {m['verify']}")
        print()
