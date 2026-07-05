# arch-layer: L0
"""
cjc/build_state.py — 构建状态机守卫 (State 模式)
==============================================

P1-c 设计模式修复: build_status 此前散落 4+ 模块用字符串直写赋值,
没有任何一处定义"哪些状态可以转到哪些状态"。rollback 把 failed/building
都强写回 registered 是非法转移 (building 中回滚会丢上下文)。

本模块引入显式 BuildState 枚举 + transition() 守卫, 所有写 build_status
的位置改经 transition() — 消除"非法状态转移"这一类隐性 bug。

合法转移表 (基于 config.BUILD_STATUS 6 状态):

  registered → building             (cmd_build 启动)
  building   → success | failed     (管线完成或步骤抛错)
  building   → partial              (部分门禁通过)
  failed     → building             (--resume-from 恢复)
  any        → registered           (rollback, 但 building 例外: 需 --force)
  success    → built                (finish 标记已构建未全量验证)
  partial    → built | success
  built      → success | partial    (补验证后)

层级归属: L0 公共底座 (仅依赖标准库 + config.BUILD_STATUS 字符串集合)
"""
from enum import Enum


class BuildState(str, Enum):
    """构建状态枚举 (值与 config.BUILD_STATUS / manifest.yaml 字符串一致)

    继承 str 让 BuildState.BUILDING == "building" 直接成立,
    YAML 序列化无需 .value 转换, 向后兼容现有 manifest 文件。
    """
    REGISTERED = "registered"
    BUILDING = "building"
    SUCCESS = "success"
    PARTIAL = "partial"
    BUILT = "built"
    FAILED = "failed"


# 合法转移表: {from_state: set(to_states)}
# 任何不在表内的转移 → transition() raise ValueError, 防隐性 bug
ALLOWED_TRANSITIONS = {
    BuildState.REGISTERED: {BuildState.BUILDING},
    BuildState.BUILDING: {BuildState.SUCCESS, BuildState.FAILED, BuildState.PARTIAL},
    BuildState.FAILED: {BuildState.BUILDING, BuildState.REGISTERED},  # resume 或 rollback
    BuildState.SUCCESS: {BuildState.BUILT, BuildState.REGISTERED},
    BuildState.PARTIAL: {BuildState.BUILT, BuildState.SUCCESS, BuildState.REGISTERED},
    BuildState.BUILT: {BuildState.SUCCESS, BuildState.PARTIAL, BuildState.REGISTERED},
    # terminal 状态不存在 — REGISTERED 是回滚兜底, 任何状态都可回到它
}


def _coerce_state(value):
    """字符串/枚举归一为 BuildState 枚举 (容错)"""
    if isinstance(value, BuildState):
        return value
    if isinstance(value, str):
        try:
            return BuildState(value)
        except ValueError:
            raise ValueError(f"未知构建状态: {value!r} (合法: {[s.value for s in BuildState]})")
    raise ValueError(f"build_status 类型非法: {type(value).__name__}")


def is_valid_transition(from_value, to_value):
    """检查转移是否合法 (不抛异常, 返回 bool)"""
    try:
        from_s = _coerce_state(from_value)
        to_s = _coerce_state(to_value)
    except ValueError:
        return False
    return to_s in ALLOWED_TRANSITIONS.get(from_s, set())


def transition(manifest, to_value, force=False):
    """守卫式状态转移 (State 模式核心)

    Args:
        manifest: 项目 manifest dict (含 build_status 字段)
        to_value: 目标状态 (字符串或 BuildState 枚举)
        force: 跳过合法性检查 (rollback --force 等场景, 慎用)
    Returns:
        manifest (副作用: build_status 已更新; 同时记录 previous_status)
    Raises:
        ValueError: 非法转移且未 force
    """
    to_s = _coerce_state(to_value)
    if not force:
        current = manifest.get("build_status")
        if current is not None:
            from_s = _coerce_state(current)
            if to_s not in ALLOWED_TRANSITIONS.get(from_s, set()):
                raise ValueError(
                    f"非法状态转移: {from_s.value} → {to_s.value} "
                    f"(合法目标: {[s.value for s in ALLOWED_TRANSITIONS.get(from_s, set())] or ['无']})"
                    f"; 如需强制请 force=True"
                )
    # 记录前状态供 rollback 追溯 (已有 previous_status 时不覆盖)
    if "previous_status" not in manifest:
        manifest["previous_status"] = manifest.get("build_status")
    manifest["build_status"] = to_s.value
    return manifest


def get_state(manifest):
    """提取 manifest 当前状态 (枚举形式, 缺省返回 REGISTERED)"""
    return _coerce_state(manifest.get("build_status", BuildState.REGISTERED.value))
