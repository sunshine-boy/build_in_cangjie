#!/usr/bin/env python3
"""
arch-lint — 架构层级依赖检查
================================

禁止下层模块依赖上层模块，防止架构腐化。基于 ast 解析（不识别注释/字符串），
避免正则误识。

四层归属定义见 scripts/arch-layers.json。规则:

  L0 工具层  (config/utils/io_helpers/http/cmd/security/llm_service/event_bus)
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

P1-b re-export 改判: utils.py 中转 io_helpers/http/cmd/security 的符号,
  `from .utils import save_text` 字面目标是 utils (L0→L0 合规), 但语义上
  save_text 定义在 io_helpers。arch-lint 解析 utils re-export 表, 把这类
  import 改判为真实定义模块, 让 PROJECT_REVIEW N2 项 (下游 import 迁移收敛)
  可被门禁监督。

用法:
  python scripts/arch-lint.py           # 检查全项目
  python scripts/arch-lint.py --quiet   # 仅输出违规, 不输出总览

CI 接入: .github/workflows/ci.yml 的 lint job 已加调用。

设计依据: PROJECT_REVIEW.md P2-1 (2026-07-05 架构评审) + P1-b (re-export 改判)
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
    "event_bus", "build_state",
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


# P3-b: 模块顶部 # arch-layer: LN 注释就近声明缓存
# {mod_name: declared_layer_int} — lint 主流程加载时填充, _layer_for_file 优先读
_LAYER_ANNOTATIONS = {}


def _load_layer_annotations(cjc_dir, steps_dir):
    """扫各模块顶部 # arch-layer: LN 注释, 构建 {mod: layer} 就近声明表 (P3-b)

    注释格式 (大小写不敏感, 必须在文件前 20 行内出现):
        # arch-layer: L0      (工具层)
        # arch-layer: L1      (数据层)
        # arch-layer: L2      (业务层)
        # arch-layer: L3      (编排层)

    Returns:
        dict: {mod_name: layer_int (0-3)}
    """
    annotations = {}

    def _scan(filepath, mod_name):
        try:
            with open(filepath, encoding="utf-8") as f:
                for _ in range(20):  # 仅扫前 20 行
                    line = f.readline()
                    if not line:
                        break
                    stripped = line.strip().lower()
                    if stripped.startswith("# arch-layer:"):
                        token = stripped.split(":", 1)[1].strip().rstrip("*/").strip()
                        if token.startswith("l") and token[1:].isdigit():
                            annotations[mod_name] = int(token[1:])
                            return
        except (OSError, ValueError):
            pass

    for fn in sorted(os.listdir(cjc_dir)):
        if fn.endswith(".py") and fn != "__init__.py":
            _scan(os.path.join(cjc_dir, fn), fn[:-3])
    if os.path.isdir(steps_dir):
        for fn in sorted(os.listdir(steps_dir)):
            if fn.endswith(".py") and fn != "__init__.py":
                _scan(os.path.join(steps_dir, fn), "steps/" + fn[:-3])
    return annotations


def _layer_for_file(mod_name, is_steps):
    """返回模块所属层 (P3-b: 优先就近 arch-layer 注释, 兜底 _layer 集中表)

    Args:
        mod_name: 模块名 (含 "steps/" 前缀若是编排层)
        is_steps: 是否 steps 子包
    Returns:
        layer int (0-3)
    """
    if mod_name in _LAYER_ANNOTATIONS:
        return _LAYER_ANNOTATIONS[mod_name]
    return _layer(mod_name.split("/")[-1], is_steps)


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


def _extract_deps_with_symbols(filepath):
    """ast 提取依赖 + 符号级信息 (P1-b re-export 改判用)

    Returns:
        dict: {target_module_name: [imported_symbol_names]}
              from .X import Y, Z → {"X": ["Y", "Z"]}
              from . import Y (Y 是模块名) → {"Y": ["*"]}  (无符号信息)
    """
    try:
        tree = ast.parse(open(filepath, encoding="utf-8").read())
    except (SyntaxError, OSError):
        return {}

    deps = defaultdict(list)
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom):
            continue
        if node.level == 0:
            continue  # 非相对导入不属同包
        if not node.module:
            # from . import Y → Y 是同级模块名, 无符号级
            for alias in node.names:
                if alias.name != "*":
                    deps[alias.name].append("*")
            continue
        target = node.module.split(".")[-1]
        for alias in node.names:
            deps[target].append(alias.name)
    return dict(deps)


def _build_reexport_map(cjc_dir):
    """构建 utils re-export 表 (P1-b)

    扫 utils.py 的 `from .X import Y, Z` 语句, 构建 {symbol: real_module} 映射。
    用于把 `from .utils import Y` 改判为真实定义模块 X — 让 arch-lint 能监督
    PROJECT_REVIEW N2 项 (下游 import 直指新模块的迁移收敛)。

    Returns:
        dict: {symbol_name: real_defining_module_name}
              如 {"save_text": "io_helpers", "run_cmd": "cmd", ...}
    """
    utils_path = os.path.join(cjc_dir, "utils.py")
    if not os.path.exists(utils_path):
        return {}
    deps = _extract_deps_with_symbols(utils_path)
    reexport = {}
    for source_mod, symbols in deps.items():
        if source_mod == "utils":  # 自导入 skip
            continue
        for sym in symbols:
            if sym == "*":
                continue
            reexport[sym] = source_mod
    return reexport


def _resolve_target(target, symbols, reexport_map):
    """改判 import 目标模块 (P1-b)

    若 caller 通过 `from .utils import save_text` 引入, 而 save_text 实际定义在
    io_helpers (utils re-export 中转), 则目标改判为 io_helpers — 让层级检查
    反映真实依赖而非过渡期伪装。

    Args:
        target: 原始目标模块名 (如 "utils")
        symbols: 该 target 引入的符号列表 (如 ["save_text", "load_yaml"])
        reexport_map: {symbol: real_module} 表
    Returns:
        (real_target: str, was_reexported: bool)
    """
    if not symbols or target != "utils":
        return target, False
    # 全部符号都走 re-export → 改判为真实模块 (取首个, 多源 re-export 极罕见)
    real_targets = {reexport_map.get(s) for s in symbols if s != "*"}
    real_targets.discard(None)
    if len(real_targets) == 1:
        return real_targets.pop(), True
    return target, False


def _detect_cycles_in_subgraph(deps_map, node_set):
    """在 deps_map 的指定节点子集内找所有环 (仅子集内边)

    P1-3: L0 工具层豁免层间互依赖, 但层内若成环则模块级 import 图不再干净 DAG。
    本函数只看 node_set 内的依赖边 (caller ∈ node_set 且 target ∈ node_set),
    用 DFS 三色标记找环, 返回 [{环上节点集合}] 去重列表。

    Args:
        deps_map: {caller: set(targets)} 全依赖图
        node_set: 待检环的节点集合 (如 L0)
    Returns:
        list[tuple]: 排序去重的环上节点元组列表 (每元组是一环的成员)
    """
    import sys as _sys
    _sys.setrecursionlimit(10000)
    sub = {u: {v for v in deps_map.get(u, ()) if v in node_set}
           for u in node_set}
    color = {}  # None=white, 1=gray, 2=black
    stack = []
    found = []

    def dfs(u):
        color[u] = 1
        stack.append(u)
        for v in sub.get(u, ()):
            cv = color.get(v, 0)
            if cv == 1:  # gray: 回边 → 环
                i = stack.index(v)
                found.append(tuple(sorted(stack[i:])))
            elif cv == 0:
                dfs(v)
        stack.pop()
        color[u] = 2

    for u in node_set:
        if color.get(u, 0) == 0:
            dfs(u)
    # 去重 (同环不同入口可能被多次发现)
    uniq = sorted(set(found))
    return uniq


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

    # P3-b: 加载就近 arch-layer 注释 (优先于集中 L0/L1 表)
    _LAYER_ANNOTATIONS.update(_load_layer_annotations(cjc_dir, steps_dir))
    annotation_count = len(_LAYER_ANNOTATIONS)

    # P1-b: 构建 utils re-export 表, 用于改判 from .utils import X 的真实目标
    reexport_map = _build_reexport_map(cjc_dir)
    reexported_count = 0  # 改判计数 (verbose 用)

    # 主模块
    for fn in sorted(os.listdir(cjc_dir)):
        if not fn.endswith(".py") or fn == "__init__.py":
            continue
        caller = fn[:-3]
        total_mods += 1
        filepath = os.path.join(cjc_dir, fn)
        # 用带符号版提取, 做 re-export 改判
        deps_with_sym = _extract_deps_with_symbols(filepath)
        resolved_targets = set()
        for t, symbols in deps_with_sym.items():
            real_t, was_re = _resolve_target(t, symbols, reexport_map)
            if was_re:
                reexported_count += 1
            resolved_targets.add(real_t)
        # from . import Y (Y 是模块名) 的兜底 — _extract_deps_with_symbols 已含,
        # 但其 symbols=["*"], _resolve_target 不改判, 直接保留
        deps_map[caller] = resolved_targets
        deps_count += len(resolved_targets)

    # steps 子包
    if os.path.isdir(steps_dir):
        for fn in sorted(os.listdir(steps_dir)):
            if not fn.endswith(".py") or fn == "__init__.py":
                continue
            caller = fn[:-3]
            total_mods += 1
            filepath = os.path.join(steps_dir, fn)
            deps_with_sym = _extract_deps_with_symbols(filepath)
            resolved_targets = set()
            for t, symbols in deps_with_sym.items():
                real_t, was_re = _resolve_target(t, symbols, reexport_map)
                if was_re:
                    reexported_count += 1
                resolved_targets.add(real_t)
            deps_map["steps/" + caller] = resolved_targets
            deps_count += len(resolved_targets)

    # 检查逆向依赖
    for caller, targets in deps_map.items():
        is_steps = caller.startswith("steps/")
        lc = _layer_for_file(caller, is_steps)
        for t in sorted(targets):
            if t == caller.split("/")[-1]:
                continue
            lt = _layer_for_file(t, t.startswith("steps/"))
            if lt == 0:
                continue  # L0 公共底座, 允许全向
            if lc < lt:
                violations.append((caller, lc, t, lt))

    # 硬检查: kg_index 必须仅依赖 config (叶节点)
    if deps_map.get("kg_index") and deps_map["kg_index"] - {"config"}:
        for bad in sorted(deps_map["kg_index"] - {"config"}):
            violations.append(("kg_index", 1, bad, _layer_for_file(bad, False)))

    # P1-3 硬检查: L0 工具层内部依赖图必须无环
    # arch-lint 豁免 L0 层间互依赖 (公共底座允许全向被依赖), 但层内若成环,
    # 模块级 import 图不再干净 DAG — PROJECT_REVIEW §2.1 曾因此声明失真
    # 仅检 L0 集合内的依赖边, 找环不报层间逆向 (豁免不变)
    l0_cycles = _detect_cycles_in_subgraph(deps_map, L0)
    for cyc in l0_cycles:
        violations.append(("L0-cycle", 0, "<-".join(sorted(cyc)), 0))

    # P3-5 硬检查: 单文件行数门禁 (守未来不超 MAX_FILE_LINES)
    # 大文件 (port 649/kg_cluster 599) 是可维护性负债, 拆分阶段1铺路:
    # 本轮先安门禁, 超阈报违规; 下一会话机械拆为叶模块后即合规
    MAX_FILE_LINES = 400  # 目标上限, 与 utils 拆分后 ~100 行对齐
    cjc_dir = os.path.join(project_root, "scripts", "cjc")
    for f in os.listdir(cjc_dir):
        if not f.endswith(".py") or f == "__init__.py":
            continue
        fp = os.path.join(cjc_dir, f)
        n_lines = sum(1 for _ in open(fp, encoding="utf-8"))
        if n_lines > MAX_FILE_LINES:
            violations.append((f"oversized:{f[:-3]}", 0,
                               f"{n_lines}L > {MAX_FILE_LINES}", 0))

    if verbose:
        print(f"📊 arch-lint: {total_mods} 模块, {deps_count} 依赖, {len(violations)} 违规")
        print(f"  P1-b re-export 改判: {reexported_count} 处 from .utils import → 真实模块")
        print(f"  P3-b arch-layer 注释: {annotation_count} 处就近声明")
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
