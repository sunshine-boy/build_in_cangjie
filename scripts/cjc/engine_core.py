"""
cjc/engine_core.py - 错误匹配引擎核心 (Phase 2)
================================================
从 engine_v2.py 拆分 (P0-2): 8 个五阶段匹配函数 + RAG 兜底 + match_error_v2 入口。
纯逻辑零 CLI 依赖, 可被 auto_fix/root_cause/step4_build/agent_runner 等复用。

下游应从此模块导入 match_error_v2 (而非 engine_v2), 避免连带加载 CLI 与交互层。

依赖: L0 (config/io_helpers) + L1 (kg_index) + L2 (corpus_rag/vector_recall/kg_health)
"""
import os
import re
from collections import Counter

from .config import GRAPH_DIR
from .utils import log_json
from .io_helpers import load_yaml

# 知识图谱索引加载已抽离至 kg_index.py (P3-6)
from .kg_index import load_index as _load_index


# === 编译阶段关键词权重 ===
STAGE_WEIGHTS = {
    "parse":    0.3,   # 解析阶段
    "compile":  1.0,   # 编译阶段 (默认)
    "link":     1.5,   # 链接阶段 (优先级高)
    "runtime":  0.8,   # 运行时
    "test":     0.5,   # 测试阶段
    "install":  0.5,   # 安装阶段
}

# === 错误严重度权重 ===
SEVERITY_WEIGHTS = {
    "error":   2.0,
    "warning": 1.0,
    "info":    0.5,
}

# === 常见仓颉编译错误模式 (正则) ===
BUILTIN_PATTERNS = {
    "cj_file_path": r'(?:src/|/)?[\w/]+\.cj',
    "cj_line_number": r'(?:line\s+|:)?(\d+)',
    "cj_function": r'(?:func|function|method)\s+(\w+)',
    "cj_import": r'(?:import)\s+([\w.]+)',
    "cj_package": r'(?:package)\s+([\w.]+)',
    "cj_type": r'(?:class|struct|enum|interface)\s+(\w+)',
    "cj_generic": r'<\s*\w+(\s*,\s*\w+)*\s*>',
    "cj_error_code": r'(?:error|ERROR|E)\s*(\d{3,4})',
}


def _tokenize(text):
    """词元分解: 将错误消息分解为有意义的词元序列

    处理: 小写化 → 按空格/标点分割 → 去停用词 → 返回词频
    """
    stopwords = {'the', 'a', 'an', 'is', 'are', 'was', 'were', 'in', 'on',
                 'at', 'to', 'for', 'of', 'and', 'or', 'not', 'with', 'by',
                 'from', 'this', 'that', 'be', 'has', 'have', 'had', 'do',
                 'does', 'did', 'will', 'would', 'can', 'could', 'should',
                 'may', 'might', 'must', 'shall'}

    text_lower = text.lower()
    tokens = re.findall(r'[a-z_]\w+', text_lower)
    return Counter(t for t in tokens if t not in stopwords and len(t) > 1)


def _extract_context(error_msg):
    """从错误消息中提取上下文信息

    Returns:
        dict: {stage, file, line, function, package, error_code}
    """
    ctx = {"stage": "compile", "score_boost": 0}

    if any(kw in error_msg.lower() for kw in ['linker', 'ld returned', 'undefined symbol']):
        ctx["stage"] = "link"
    elif any(kw in error_msg.lower() for kw in ['runtime', 'nullpointer', 'indexoutof']):
        ctx["stage"] = "runtime"
    elif any(kw in error_msg.lower() for kw in ['test failed', 'assertion']):
        ctx["stage"] = "test"

    fp_match = re.search(BUILTIN_PATTERNS["cj_file_path"], error_msg)
    if fp_match:
        ctx["file"] = fp_match.group(0)
        ctx["score_boost"] += 0.1

    ln_match = re.search(BUILTIN_PATTERNS["cj_line_number"], error_msg)
    if ln_match:
        ctx["line"] = int(ln_match.group(1))
        ctx["score_boost"] += 0.05

    ec_match = re.search(BUILTIN_PATTERNS["cj_error_code"], error_msg)
    if ec_match:
        ctx["error_code"] = ec_match.group(0)
        ctx["score_boost"] += 0.1

    return ctx


def _coarse_filter_v2(error_msg, index_entries, vector_recall_ids=None):
    """阶段 1: 增强版索引粗筛 (A1 升级: 支持向量召回候选放宽关键词门槛)"""
    error_tokens = _tokenize(error_msg)
    error_context = _extract_context(error_msg)
    error_lower = error_msg.lower()

    vector_scores = {r["id"]: r["score"] for r in (vector_recall_ids or [])}
    vector_id_set = set(vector_scores.keys())

    matches = []

    for entry in index_entries:
        keywords = entry.get("match_keywords", "")
        entry_id = entry.get("id", "")
        is_vector_candidate = entry_id in vector_id_set

        if not keywords and not is_vector_candidate:
            continue

        keyword_list = [k.strip().strip('"').lower() for k in keywords.split(",")] if keywords else []

        kw_matched = sum(1 for kw in keyword_list if kw and kw in error_lower)
        kw_score = kw_matched / max(len(keyword_list), 1) if keyword_list else 0

        if kw_matched == 0 and not is_vector_candidate:
            continue

        entry_text = f"{entry.get('title', '')} {keywords}".lower()
        entry_tokens = _tokenize(entry_text)
        intersection = len(set(error_tokens.keys()) & set(entry_tokens.keys()))
        union = len(set(error_tokens.keys()) | set(entry_tokens.keys()))
        jaccard = intersection / max(union, 1)

        entry_stage = "compile"
        if entry.get("category") == "link":
            entry_stage = "link"
        elif entry.get("category") == "runtime":
            entry_stage = "runtime"
        stage_bonus = 1.0
        if error_context["stage"] == entry_stage:
            stage_bonus = STAGE_WEIGHTS.get(error_context["stage"], 1.0)

        sev = entry.get("severity", "warning")
        severity_bonus = SEVERITY_WEIGHTS.get(sev, 1.0)

        vector_score = vector_scores.get(entry_id, 0.0)

        final_score = (
            kw_score * 0.36 +
            jaccard * 0.27 +
            (stage_bonus / 2.0) * 0.135 +
            (severity_bonus / 2.0) * 0.09 +
            error_context["score_boost"] * 0.045 +
            vector_score * 0.10
        )

        matches.append({
            "entry": entry,
            "score": round(final_score, 4),
            "kw_score": round(kw_score, 3),
            "jaccard": round(jaccard, 3),
            "vector_score": round(vector_score, 3),
            "stage_bonus": round(stage_bonus, 2),
            "id": entry.get("id", ""),
            "title": entry.get("title", "").strip('"'),
            "category": entry.get("category", ""),
            "severity": entry.get("severity", ""),
            "context": error_context,
        })

    matches.sort(key=lambda x: x["score"], reverse=True)
    return matches


def _fine_rank_v2(matches, error_msg):
    """阶段 2: 增强版精排

    加载 KV 后重新计算置信度:
      - root_cause 与 error_msg 的词元重叠
      - solution 中包含可验证命令
      - regex_patterns 精确匹配
    """
    for m in matches:
        kv_path = os.path.join(GRAPH_DIR, f"{m['id']}.kv")
        if not os.path.exists(kv_path):
            m["root_cause"] = ""
            m["solution"] = ""
            m["verify"] = ""
            m["principles"] = []
            m["regex_patterns"] = []
            continue

        kv_data = load_yaml(kv_path)
        m["root_cause"] = kv_data.get("root_cause", "")
        m["solution"] = kv_data.get("solution", "")
        m["verify"] = kv_data.get("verify", "")
        m["principles"] = kv_data.get("principles", [])
        m["regex_patterns"] = kv_data.get("regex_patterns", [])

        regex_bonus = 0
        for rp in m["regex_patterns"]:
            try:
                if re.search(rp, error_msg, re.IGNORECASE):
                    regex_bonus += 0.15
            except re.error:
                pass

        root_bonus = 0
        if m["root_cause"]:
            rc_tokens = _tokenize(m["root_cause"])
            error_tokens = _tokenize(error_msg)
            overlap = len(set(rc_tokens.keys()) & set(error_tokens.keys()))
            root_bonus = min(overlap * 0.05, 0.3)

        m["score"] += regex_bonus + root_bonus
        m["regex_bonus"] = round(regex_bonus, 3)
        m["root_bonus"] = round(root_bonus, 3)

    matches.sort(key=lambda x: x["score"], reverse=True)
    return matches


def _generate_solutions_v2(matches):
    """阶段 3: 增强版方案生成"""
    for m in matches:
        solution = m.get("solution", "")
        if not solution:
            m["action"] = ""
            m["command"] = ""
            m["steps"] = []
            continue

        lines = solution.strip().split("\n")
        m["action"] = lines[0].strip().lstrip("0123456789. -")

        cmd_pattern = r'(?:cjpm\s+\w+|cjc\s+\w+|xattr\s+\S+|pip\s+\S+|brew\s+\S+|apt\s+\S+|git\s+\S+)'
        cmds = re.findall(cmd_pattern, solution)
        m["command"] = cmds[0] if cmds else ""

        steps = []
        for line in lines:
            stripped = line.strip()
            if re.match(r'^\d+[\.\)]\s', stripped):
                steps.append({"step": len(steps) + 1, "action": stripped})
            elif stripped and not stripped.startswith("#"):
                steps.append({"step": len(steps) + 1, "action": stripped})
        m["steps"] = steps[:5]

    return matches


def _principle_filter_v2(matches, platform=None):
    """阶段 4: 增强版原则过滤"""
    forbidden_principles = ["P999"]
    filtered = []

    for m in matches:
        principles = m.get("principles", [])
        if any(p in forbidden_principles for p in principles):
            continue

        m["platform_warning"] = None
        if platform:
            entry_platforms = m.get("platforms", [])
            if entry_platforms and platform not in entry_platforms:
                m["platform_warning"] = f"该方案未在 {platform} 平台验证"

        filtered.append(m)

    return filtered


def _output_v2(matches, top_k=5):
    """阶段 5: 输出结果

    添加置信度标记:
      high:   score > 0.7
      medium: score > 0.4
      low:    score > 0.1
    """
    results = []
    for m in matches[:top_k]:
        score = m["score"]
        if score > 0.7:
            confidence = "high"
        elif score > 0.4:
            confidence = "medium"
        else:
            confidence = "low"

        m["confidence"] = confidence
        results.append(m)

    return results


# ================================================================
#  MatchStage 协议 (P2-a Chain of Responsibility + Strategy)
#  将五阶段各包为 Stage 对象, match_error_v2 退化为「按序调用 stage list」
#  消除 _v2 版本号命名债 — 新版本通过替换 stage 实而非新建 match_error_v3
# ================================================================

class MatchStage:
    """错误匹配阶段协议 (Chain of Responsibility)

    子类实现 __call__(matches, ctx) -> list, 输入候选列表 + 上下文字典,
    输出加工后的列表。ctx 含 error_msg/platform/index/vector_recall_ids 等字段。

    P4-2 协议显式化:
        matches: Optional[list] — 链首阶段 (如 _CoarseFilterStage) 收 None,
                 应从 ctx 生成候选并返回 list; 非链首阶段收前一阶段输出 list。
                 新增 stage 若误接链首会拿到 None, 应显式处理或断言。
        ctx: dict — 上下文字典, 链全程共享
        returns: list — 加工后的候选列表 (非 None)
    """

    name = "stage"  # 阶段名 (诊断用)

    def __call__(self, matches: "list | None", ctx: dict) -> list:
        raise NotImplementedError


class _CoarseFilterStage(MatchStage):
    """阶段 1: 增强版索引粗筛 (链首 — 从 ctx 生成候选, 忽略 matches 参数)"""

    name = "coarse_filter"

    def __call__(self, matches: "list | None", ctx: dict) -> list:
        # matches 此处为 None — 粗筛是链首, 从 index 生成候选
        return _coarse_filter_v2(
            ctx["error_msg"], ctx["index"],
            vector_recall_ids=ctx.get("vector_recall_ids", []),
        )


class _FineRankStage(MatchStage):
    """阶段 2: 精排加成"""

    name = "fine_rank"

    def __call__(self, matches: "list | None", ctx: dict) -> list:
        # P5 问题5: 非链首 stage 收 None 说明被误接到链首 — fail-fast 防静默 NPE
        assert matches is not None, (
            f"{self.name} 非链首阶段，应收前一阶段输出 list，得 None——"
            f"检查 stages 列表顺序 (链首应为 _CoarseFilterStage)"
        )
        return _fine_rank_v2(matches, ctx["error_msg"])


class _GenerateSolutionsStage(MatchStage):
    """阶段 3: 方案生成"""

    name = "generate_solutions"

    def __call__(self, matches: "list | None", ctx: dict) -> list:
        assert matches is not None, (
            f"{self.name} 非链首阶段，应收前一阶段输出 list，得 None——"
            f"检查 stages 列表顺序 (链首应为 _CoarseFilterStage)"
        )
        return _generate_solutions_v2(matches)


class _PrincipleFilterStage(MatchStage):
    """阶段 4: 原则过滤"""

    name = "principle_filter"

    def __call__(self, matches: "list | None", ctx: dict) -> list:
        assert matches is not None, (
            f"{self.name} 非链首阶段，应收前一阶段输出 list，得 None——"
            f"检查 stages 列表顺序 (链首应为 _CoarseFilterStage)"
        )
        return _principle_filter_v2(matches, ctx.get("platform"))


class _OutputStage(MatchStage):
    """阶段 5: 置信度输出格式化"""

    name = "output"

    def __call__(self, matches: "list | None", ctx: dict) -> list:
        assert matches is not None, (
            f"{self.name} 非链首阶段，应收前一阶段输出 list，得 None——"
            f"检查 stages 列表顺序 (链首应为 _CoarseFilterStage)"
        )
        return _output_v2(matches)


# 默认五阶段链 (按序调用, 替换某环即可升级)
DEFAULT_MATCH_STAGES = [
    _CoarseFilterStage(),
    _FineRankStage(),
    _GenerateSolutionsStage(),
    _PrincipleFilterStage(),
    _OutputStage(),
]


def _rag_fallback(error_msg, top_k=3):
    """阶段 5.5: RAG 兜底 — 当知识图谱匹配不足时查询 CangjieCorpus

    对齐 cangjie_runtime release/1.0 (30 std 模块)

    当 Phase 4 产出的匹配结果置信度均低于 medium 时，
    自动降级到 CangjieCorpus 进行全文检索。
    """
    try:
        from .corpus_rag import rag_lookup, _extract_search_terms
        rag_results = rag_lookup(error_msg)

        if not rag_results:
            return []

        # 相对归一化: 以结果集最大 score 为分母, 保证落在 [0,1]
        max_score = max(r["score"] for r in rag_results)
        denom = max_score if max_score > 0 else 1.0

        fallback_matches = []
        for r in rag_results[:top_k]:
            fallback_matches.append({
                "id": "RAG-" + r["section"].upper(),
                "title": r["title"],
                "score": round(r["score"] / denom, 4),
                "confidence": "medium",
                "rag_source": r["path"],
                "rag_snippet": r.get("snippet", "")[:300],
                "root_cause": "请查阅 CangjieCorpus 文档了解详情",
                "solution": f"参考文档: {r['path']}",
                "category": r["section"],
            })

        return fallback_matches
    except Exception as e:
        log_json("engine_v2_warn", {"action": "rag_fallback", "error": str(e)})
        return []


def match_error_v2(error_msg, platform=None, enable_rag=True, stages=None):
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
