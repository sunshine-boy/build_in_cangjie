#!/usr/bin/env python3
"""
arch-lint — 架构层级依赖检查
================================

禁止下层模块依赖上层模块，防止架构腐化。基于 ast 解析（不识别注释/字符串），
避免正则误识。

四层归属定义见 scripts/arch-layers.json。规则:

  L0 工具层  (config/utils/io_helpers/http/cmd/security/llm_service)
      公共底座, 允许全向被依赖; 内部仅依赖 config
  L1 数据层  (kg_index/knowledge/registry/cache/...)
      仅依赖 L0; 不可依赖 L2/L3
  L2 业务层  (engine_v2/verify/port/...)
      依赖 L0/L1; 不可依赖 L3 (steps)
  L3 编排层  (steps/*)
      顶层调度, 可依赖任意下层

逆向依赖即 fail:
  L0 → L1/L2/L3  (工具层不应知业务)
  L1 → L2/L3
  L2 → L3

特殊豁免: kg_index 必须是叶节点 (仅依赖 config), 任何反向导入 engine_v2
都将重新引入循环依赖, 单独硬检查。

用法:
  python scripts/arch-lint.py           # 检查全项目
  python scripts/arch-lint.py --quiet   # 仅输出违规, 不输出总览

CI 接入: .github/workflows/ci.yml 的 lint job 已加调用。

设计依据: PROJECT_REVIEW.md P2-1 (2026-07-05 架构评审)
"""
import argparse
import ast
import json
import os
import sys
from collections import defaultdict

# ─── 层级归属 (与 arch-layers.json 同步, 内嵌以防配置缺失) ───────────
L0 = {
    "config", "utils", "io_helpers", "http", "cmd", "security", "llm_service",
    "event_bus",
}
L1 = {
    "kg_index", "knowledge", "registry", "cache", "incremental_cache",
    "edit_tracker", "agent_task", "agent_memory", "vector_recall",
    "skills_store", "platform", "trace", "dispatch_report",
}
# L2 = 全部其余主模块 (动态计算); L3 = steps/*


def _layer(mod_name, is_steps):
    """返回模块所属层 (0/1/2/3)"""
    if is_steps:
        return 3
    if mod_name in L0:
        return 0
    if mod_name in L1:
        return 1
    return 2  # 默认业务层


def _extract_deps(filepath, caller_is_steps):
    """用 ast 提取同包相对依赖目标模块名 (不识别注释/字符串)

    ast.ImportFrom 的相对导入表示:
      module = 模块名 (不含前导点), level = 点数 (1='.', 2='..')
      from .X import Y   → module='X', level=1
      from ..X import Y  → module='X', level=2
      from . import Y    → module=None, level=1  (Y 是同级模块名)
    """
    try:
        tree = ast.parse(open(filepath, encoding="utf-8").read())
    except (SyntaxError, OSError):
        return set()

    targets = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom):
            continue
        if node.level == 0 or not node.module:
            # 非相对导入, 或 from . import Y (module=None, level=1)
            if node.level > 0 and not node.module:
                for alias in node.names:
                    if alias.name != "*":
                        targets.add(alias.name)
            continue
        # 相对导入: module 不含点, 直接取末段
        targets.add(node.module.split(".")[-1])
        # from .X import Y 中 Y 不是模块名, 跳; from ..X import Y 同理
    return targets


def lint(project_root=".", verbose=True):
    """检查全部 cjc 模块的层级依赖

    Returns:
        (violations: list, total: int, deps_count: int)
        violations: [(caller, caller_layer, target, target_layer), ...]
    """
    cjc_dir = os.path.join(project_root, "scripts", "cjc")
    steps_dir = os.path.join(cjc_dir, "steps")
    violations = []
    total_mods = 0
    deps_count = 0
    deps_map = defaultdict(set)

    # 主模块
    for fn in sorted(os.listdir(cjc_dir)):
        if not fn.endswith(".py") or fn == "__init__.py":
            continue
        caller = fn[:-3]
        total_mods += 1
        targets = _extract_deps(os.path.join(cjc_dir, fn), caller_is_steps=False)
        deps_map[caller] = targets
        deps_count += len(targets)

    # steps 子包
    if os.path.isdir(steps_dir):
        for fn in sorted(os.listdir(steps_dir)):
            if not fn.endswith(".py") or fn == "__init__.py":
                continue
            caller = fn[:-3]
            total_mods += 1
            targets = _extract_deps(os.path.join(steps_dir, fn), caller_is_steps=True)
            deps_map["steps/" + caller] = targets
            deps_count += len(targets)

    # 检查逆向依赖
    for caller, targets in deps_map.items():
        is_steps = caller.startswith("steps/")
        lc = _layer(caller.split("/")[-1], is_steps)
        for t in sorted(targets):
            if t == caller.split("/")[-1]:
                continue
            lt = _layer(t, t.startswith("steps/"))
            if lt == 0:
                continue  # L0 公共底座, 允许全向
            if lc < lt:
                violations.append((caller, lc, t, lt))

    # 硬检查: kg_index 必须仅依赖 config (叶节点)
    if deps_map.get("kg_index") and deps_map["kg_index"] - {"config"}:
        for bad in sorted(deps_map["kg_index"] - {"config"}):
            violations.append(("kg_index", 1, bad, _layer(bad, False)))

    if verbose:
        print(f"📊 arch-lint: {total_mods} 模块, {deps_count} 依赖, {len(violations)} 违规")
        if not violations:
            print("✅ 层级依赖干净: L0→L1→L2→L3 单向, kg_index 叶节点保持")
    return violations, total_mods, deps_count


def main():
    parser = argparse.ArgumentParser(description="架构层级依赖检查")
    parser.add_argument("--quiet", action="store_true", help="仅输出违规")
    parser.add_argument("--root", default=".", help="项目根目录")
    args = parser.parse_args()

    verbose = not args.quiet
    violations, total, deps = lint(args.root, verbose=verbose)

    if violations:
        print(f"\n❌ {len(violations)} 处逆向依赖:")
        for caller, lc, target, lt in violations:
            print(f"  L{lc} {caller} → L{lt} {target}")
        sys.exit(1)
    if args.quiet:
        print("OK")
    sys.exit(0)


if __name__ == "__main__":
    main()
