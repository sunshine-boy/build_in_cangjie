"""cjc/engine_core_pipeline.py — 错误匹配引擎: 主入口装配 (拆分阶段3: 自 engine_core.py 拆出)

机械拆分自 engine_core.py L439-502 (match_error_v2)。
下游 `from ..engine_core import match_error_v2` (auto_fix/root_cause/step4_build/engine_v2) +
`from cjc.engine_core import match_error_v2` (tests) 经壳 re-export 透传不变。
依赖 engine_core_stages 的 DEFAULT_MATCH_STAGES + _rag_fallback。
"""
from .utils import log_json
from .kg_index import load_index as _load_index
from .engine_core_stages import DEFAULT_MATCH_STAGES, _rag_fallback


def match_error_v2(error_msg: str, platform=None, enable_rag=True, stages=None) -> None:
    """完整的 Phase 2 五阶段错误匹配 + RAG 兜底 (A1: 含向量召回)

    P2-a Chain of Responsibility 重构: 五阶段抽为 MatchStage 协议,
    本函数退化为「按序调用 stage list」— 消除 _v2 版本号命名债,
    新版本通过替换 stages 列表实现而非新建 match_error_v3。

    Args:
        stages: 可选 stage 列表 (默认 DEFAULT_MATCH_STAGES); 测试可传
                stub stage 替换某环, 或传 [] 跳过所有阶段。
    """
    if not error_msg:
        return []

    if stages is None:
        stages = DEFAULT_MATCH_STAGES

    index = _load_index()
    if not index:
        if enable_rag:
            return _rag_fallback(error_msg)
        return []

    try:
        from .vector_recall import vector_recall
        vector_results = vector_recall(error_msg, top_k=30)
    except Exception as e:
        # numpy 矩阵运算内部异常不可控, 保留 broad 但加日志
        log_json("engine_v2_warn", {"action": "vector_recall", "error": str(e)})
        vector_results = []

    ctx = {
        "error_msg": error_msg,
        "platform": platform,
        "index": index,
        "vector_recall_ids": vector_results,
    }

    # 按序调用 stage 链 — Chain of Responsibility
    matches = None  # 首阶段 (CoarseFilter) 从 ctx 生成, 不接前级输入
    for stage in stages:
        matches = stage(matches, ctx)

    results = matches if matches is not None else []

    if enable_rag and results:
        high_conf = sum(1 for r in results if r.get("confidence") == "high")
        medium_conf = sum(1 for r in results if r.get("confidence") == "medium")

        if high_conf < 1 and medium_conf < 2:
            rag_results = _rag_fallback(error_msg)
            if rag_results:
                from .utils import print_status
                print_status(f"知识图谱匹配度不足，启用 CangjieCorpus RAG 兜底 ({len(rag_results)} 条)", "INFO")
                results.extend(rag_results)

    # A3 健康度量: 记录本次查询
    try:
        from .kg_health import record_lookup
        record_lookup(error_msg, results)
    except Exception as e:
        log_json("engine_warn", {"action": "record_lookup", "error": str(e)})

    return results
