"""
cjc/engine_v2.py - 增强版五阶段错误匹配引擎 (Phase 2)
========================================================

相比 Phase 1 的升级:
  1. 多维度评分: Token分解 + 关键词密度 + 编辑距离容错
  2. 正则模式匹配: KV 中可定义 regex_patterns 进行精确匹配
  3. 严重度加权: error 比 warning 优先级更高
  4. 上下文感知: 提取文件路径、行号、编译阶段进行加权
  5. 置信度计算: 根据匹配维度数输出 0-100% 置信度
  6. 反馈闭环: 记录匹配结果，优先后续匹配
"""

import os
import sys
import re
import math
from collections import Counter

from .config import GRAPH_DIR, DOC_DIR
from .utils import print_status, format_step, load_yaml, log_json


def _load_index():
    """加载知识图谱主索引
    
    此函数定义在 engine_v2 而非 engine 中，以避免 engine.py 和 engine_v2.py
    之间的循环导入。其他模块通过 `from .engine import _load_index` 导入，
    engine.py 现为 engine_v2 的薄包装。
    """
    index_path = os.path.join(GRAPH_DIR, "index.tsv")
    if not os.path.exists(index_path):
        return []
    
    entries = []
    with open(index_path, "r", encoding="utf-8") as f:
        lines = f.read().strip().split("\n")
        if len(lines) < 2:
            return []
        
        headers = lines[0].split("\t")
        for line in lines[1:]:
            if not line.strip():
                continue
            values = line.split("\t")
            entry = dict(zip(headers, values))
            entries.append(entry)
    
    return entries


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
    # 分词
    tokens = re.findall(r'[a-z_]\w+', text_lower)
    # 去停用词
    return Counter(t for t in tokens if t not in stopwords and len(t) > 1)


def _extract_context(error_msg):
    """从错误消息中提取上下文信息
    
    Returns:
        dict: {stage, file, line, function, package, error_code}
    """
    ctx = {"stage": "compile", "score_boost": 0}
    
    # 检测编译阶段
    if any(kw in error_msg.lower() for kw in ['linker', 'ld returned', 'undefined symbol']):
        ctx["stage"] = "link"
    elif any(kw in error_msg.lower() for kw in ['runtime', 'nullpointer', 'indexoutof']):
        ctx["stage"] = "runtime"
    elif any(kw in error_msg.lower() for kw in ['test failed', 'assertion']):
        ctx["stage"] = "test"
    
    # 提取文件路径
    fp_match = re.search(BUILTIN_PATTERNS["cj_file_path"], error_msg)
    if fp_match:
        ctx["file"] = fp_match.group(0)
        ctx["score_boost"] += 0.1
    
    # 提取行号
    ln_match = re.search(BUILTIN_PATTERNS["cj_line_number"], error_msg)
    if ln_match:
        ctx["line"] = int(ln_match.group(1))
        ctx["score_boost"] += 0.05
    
    # 提取错误码
    ec_match = re.search(BUILTIN_PATTERNS["cj_error_code"], error_msg)
    if ec_match:
        ctx["error_code"] = ec_match.group(0)
        ctx["score_boost"] += 0.1
    
    return ctx


def _coarse_filter_v2(error_msg, index_entries, vector_recall_ids=None):
    """阶段 1: 增强版索引粗筛 (A1 升级: 支持向量召回候选放宽关键词门槛)

    评分维度:
      - keyword_match:  关键词匹配数 / 总关键词数 (40%)
      - token_overlap:  词元重叠度 Jaccard 系数 (30%)
      - stage_bonus:    编译阶段权重加成 (15%)
      - severity_bonus: 严重度权重加成 (10%)
      - context_boost:  上下文提取加成 (5%)

    A1 向量召回集成:
      - vector_recall_ids: 向量召回的 top-K 候选 ID 集合
      - 若 entry.id 在 vector_recall_ids 中, 即使 kw_matched==0 也保留 (语义近似候选)
      - 向量召回候选额外获得 vector_score 加成 (0-0.1, 来自召回分数)
    """
    error_tokens = _tokenize(error_msg)
    error_context = _extract_context(error_msg)
    error_lower = error_msg.lower()

    # 向量召回分数查找表 (id → score)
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

        # === 维度 1: 关键词匹配 (0-1) ===
        kw_matched = sum(1 for kw in keyword_list if kw and kw in error_lower)
        kw_score = kw_matched / max(len(keyword_list), 1) if keyword_list else 0

        if kw_matched == 0 and not is_vector_candidate:
            continue  # 非向量候选且无关键词匹配, 跳过

        # === 维度 2: 词元重叠 (Jaccard) ===
        entry_text = f"{entry.get('title', '')} {keywords}".lower()
        entry_tokens = _tokenize(entry_text)
        intersection = len(set(error_tokens.keys()) & set(entry_tokens.keys()))
        union = len(set(error_tokens.keys()) | set(entry_tokens.keys()))
        jaccard = intersection / max(union, 1)
        
        # === 维度 3: 编译阶段加成 ===
        entry_stage = "compile"
        if entry.get("category") == "link":
            entry_stage = "link"
        elif entry.get("category") == "runtime":
            entry_stage = "runtime"
        stage_bonus = 1.0
        if error_context["stage"] == entry_stage:
            stage_bonus = STAGE_WEIGHTS.get(error_context["stage"], 1.0)
        
        # === 维度 4: 严重度加成 ===
        sev = entry.get("severity", "warning")
        severity_bonus = SEVERITY_WEIGHTS.get(sev, 1.0)

        # === 维度 5: 向量召回加成 (A1) ===
        # 向量召回候选获得 0-0.1 的额外加成 (来自 char n-gram TF-IDF 余弦相似度)
        # 这让语义近似但关键词不精确匹配的候选也能获得合理排名
        vector_score = vector_scores.get(entry_id, 0.0)

        # === 综合评分 (A1: 加 vector_score 维度, 权重 0.10, 其他维度等比缩减) ===
        final_score = (
            kw_score * 0.36 +
            jaccard * 0.27 +
            (stage_bonus / 2.0) * 0.135 +  # 归一化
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
    
    # 按综合评分排序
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
        
        # 正则精确匹配加成
        regex_bonus = 0
        for rp in m["regex_patterns"]:
            try:
                if re.search(rp, error_msg, re.IGNORECASE):
                    regex_bonus += 0.15
            except re.error:
                pass
        
        # root_cause 词元重叠加成
        root_bonus = 0
        if m["root_cause"]:
            rc_tokens = _tokenize(m["root_cause"])
            error_tokens = _tokenize(error_msg)
            overlap = len(set(rc_tokens.keys()) & set(error_tokens.keys()))
            root_bonus = min(overlap * 0.05, 0.3)
        
        # 更新得分
        m["score"] += regex_bonus + root_bonus
        m["regex_bonus"] = round(regex_bonus, 3)
        m["root_bonus"] = round(root_bonus, 3)
    
    # 重新排序
    matches.sort(key=lambda x: x["score"], reverse=True)
    return matches


def _generate_solutions_v2(matches):
    """阶段 3: 增强版方案生成
    
    为每个匹配项生成:
      - action: 第一个可执行步骤
      - command: 提取 solution 中的 shell 命令
      - steps: 分解为有序步骤列表
    """
    for m in matches:
        solution = m.get("solution", "")
        if not solution:
            m["action"] = ""
            m["command"] = ""
            m["steps"] = []
            continue
        
        # 提取第一行作为 action
        lines = solution.strip().split("\n")
        m["action"] = lines[0].strip().lstrip("0123456789. -")
        
        # 提取 shell 命令
        cmd_pattern = r'(?:cjpm\s+\w+|cjc\s+\w+|xattr\s+\S+|pip\s+\S+|brew\s+\S+|apt\s+\S+|git\s+\S+)'
        cmds = re.findall(cmd_pattern, solution)
        m["command"] = cmds[0] if cmds else ""
        
        # 分解为有序步骤
        steps = []
        for line in lines:
            stripped = line.strip()
            if re.match(r'^\d+[\.\)]\s', stripped):  # 编号步骤
                steps.append({"step": len(steps) + 1, "action": stripped})
            elif stripped and not stripped.startswith("#"):
                steps.append({"step": len(steps) + 1, "action": stripped})
        m["steps"] = steps[:5]  # 最多 5 步
    
    return matches


def _principle_filter_v2(matches, platform=None):
    """阶段 4: 增强版原则过滤
    
    过滤维度:
      - 禁止原则: P999 类型，直接排除
      - 平台不适用: macOS/Windows/Linux 不匹配的跳过
      - 编译器版本不兼容: 标注警告
    """
    forbidden_principles = ["P999"]
    filtered = []
    
    for m in matches:
        # 禁止原则过滤
        principles = m.get("principles", [])
        if any(p in forbidden_principles for p in principles):
            continue
        
        # 平台适配过滤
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
        # 计算置信度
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
        # (旧实现硬编码 /10.0, 但 search_corpus 的 score 无固定上界:
        #  短语命中20 + 关键词累加 + 分类加权, 可达 17.5+)
        max_score = max(r["score"] for r in rag_results)
        denom = max_score if max_score > 0 else 1.0
        
        fallback_matches = []
        for r in rag_results[:top_k]:
            fallback_matches.append({
                "id": "RAG-" + r["section"].upper(),
                "title": r["title"],
                "score": round(r["score"] / denom, 4),  # 相对归一化到 [0,1]
                "confidence": "medium",
                "rag_source": r["path"],
                "rag_snippet": r.get("snippet", "")[:300],
                "root_cause": "请查阅 CangjieCorpus 文档了解详情",
                "solution": f"参考文档: {r['path']}",
                "category": r["section"],
            })
        
        return fallback_matches
    except ImportError:
        return []
    except Exception as e:
        from .utils import print_status
        print_status(f"RAG 查询失败: {e}", "WARN")
        return []


def match_error_v2(error_msg, platform=None, enable_rag=True):
    """完整的 Phase 2 五阶段错误匹配 + RAG 兜底 (A1: 含向量召回)"""
    if not error_msg:
        return []

    index = _load_index()
    if not index:
        # 索引不存在时直接走 RAG
        if enable_rag:
            return _rag_fallback(error_msg)
        return []

    # A1: 向量召回 top-30 候选 (char n-gram TF-IDF, 捕获拼写错误+语义近似)
    # 失败时返回空列表, _coarse_filter_v2 退化为纯关键词匹配 (向后兼容)
    try:
        from .vector_recall import vector_recall
        vector_results = vector_recall(error_msg, top_k=30)
    except Exception:
        vector_results = []

    matches = _coarse_filter_v2(error_msg, index, vector_recall_ids=vector_results)
    matches = _fine_rank_v2(matches, error_msg)
    matches = _generate_solutions_v2(matches)
    matches = _principle_filter_v2(matches, platform)
    results = _output_v2(matches)

    # 当结果置信度不足时，启用 RAG 兜底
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


def cmd_engine_v2(args):
    """CLI 入口: cjc-run.py engine "<error message>"
    
    用法:
      cjc-run.py engine "<error message>"          五阶段匹配 + RAG 兜底
      cjc-run.py engine "<error message>" --no-rag  禁用 RAG 兜底
      cjc-run.py engine -i                          交互模式 (E3)
      cjc-run.py engine --interactive               交互模式
    """
    interactive = False
    enable_rag = True
    error_parts = []

    for a in args:
        if a in ("-i", "--interactive"):
            interactive = True
        elif a == "--no-rag":
            enable_rag = False
        else:
            error_parts.append(a)

    if interactive:
        _interactive_engine(enable_rag)
        return

    error_msg = " ".join(error_parts)

    if not error_msg:
        print("用法: cjc-run.py engine \"<error message>\"")
        print("      cjc-run.py engine -i                  交互模式 (E3)")
        sys.exit(1)

    print(format_step(f"🔍 错误匹配引擎 v2 (RAG={'开' if enable_rag else '关'})"))
    print(f"  错误消息: {error_msg[:200]}...")

    results = match_error_v2(error_msg, enable_rag=enable_rag)

    if not results:
        print_status("未找到匹配项", "WARN")
        print_status("提示: 运行 cjc-run.py corpus sync 同步 CangjieCorpus 后可获得 RAG 匹配", "INFO")
        return

    print(f"\n  找到 {len(results)} 个匹配项:\n")

    for i, m in enumerate(results, 1):
        print(f"  [{i}] {m['id']} — {m.get('title', '')}")
        print(f"      匹配度: {m.get('score', 0):.3f}  (置信度: {m.get('confidence', 'unknown')})")

        if m.get("rag_source"):
            print(f"      📖 来源: CangjieCorpus → {m.get('rag_source', '')}")

        if m.get("root_cause"):
            root = m["root_cause"][:200]
            print(f"      根因: {root}")

        if m.get("solution"):
            sol = m["solution"][:200]
            print(f"      方案: {sol}")

        if m.get("command"):
            print(f"      命令: {m['command']}")

        if m.get("rag_snippet"):
            print(f"      文档片段: {m['rag_snippet'][:200]}")

        print()


# ─── E3 交互式诊断 TUI ─────────────────────────────────

_FOLLOW_UP_QUESTIONS = [
    ("错误发生在哪个阶段?", ["编译 (compile)", "链接 (link)", "运行时 (runtime)", "依赖 (dependency)"]),
    ("错误类型是什么?", ["语法错误", "类型错误", "未解析引用", "平台兼容", "其他"]),
    ("平台是什么?", ["macOS", "Linux", "Windows", "HarmonyOS"]),
]


def _interactive_engine(enable_rag=True):
    """交互式诊断模式: 多轮问答定位 root_cause"""
    print(format_step("🔍 交互式错误诊断 (E3)"))
    print("  输入错误消息, 系统将匹配知识图谱。")
    print("  匹配度不足时将引导补充上下文。")
    print("  输入 'quit' 或 'q' 退出。\n")

    history = []

    while True:
        # 输入错误消息
        print("─" * 50)
        error_msg = input("  📝 请输入错误消息: ").strip()

        if error_msg.lower() in ("quit", "q", "exit"):
            print_status("退出交互模式", "INFO")
            break

        if not error_msg:
            continue

        history.append(("user", error_msg))
        results = match_error_v2(error_msg, enable_rag=enable_rag)

        # 分析匹配质量
        high_conf = sum(1 for r in results if r.get("confidence") == "high")
        medium_conf = sum(1 for r in results if r.get("confidence") == "medium")

        if results and (high_conf > 0 or medium_conf > 1):
            # 匹配质量好 → 显示结果
            _show_interactive_results(results)
            choice = input("\n  💡 查看详情? (输入编号 1-N, 或回车继续): ").strip()
            if choice.isdigit():
                idx = int(choice) - 1
                if 0 <= idx < len(results):
                    _show_detail(results[idx])
            # 问是否继续
            again = input("\n  🔄 继续诊断新错误? (Y/n): ").strip().lower()
            if again == "n":
                break
            continue

        # 匹配质量不足 → 引导补充上下文
        if results:
            print_status(f"匹配度不足 (高置信度: {high_conf}), 尝试补充上下文", "INFO")
            _show_interactive_results(results[:3])
        else:
            print_status("未匹配到知识条目", "WARN")

        # 追问
        print("\n  💬 请补充以下信息以精确定位:\n")
        refined = error_msg

        for question, options in _FOLLOW_UP_QUESTIONS:
            print(f"  {question}")
            for i, opt in enumerate(options, 1):
                print(f"    [{i}] {opt}")
            ans = input("  选择 (或回车跳过): ").strip()
            if ans.isdigit() and 1 <= int(ans) <= len(options):
                chosen = options[int(ans) - 1]
                refined += f" {chosen}"
                history.append(("refine", chosen))

        # 用精炼后的查询重新匹配
        if refined != error_msg:
            print_status("重新匹配...", "STEP")
            results = match_error_v2(refined, enable_rag=enable_rag)

        if results:
            _show_interactive_results(results)
            choice = input("\n  💡 查看详情? (输入编号 1-N, 或回车继续): ").strip()
            if choice.isdigit():
                idx = int(choice) - 1
                if 0 <= idx < len(results):
                    _show_detail(results[idx])
        else:
            print_status("仍无匹配。可通过 cjc-run.py graph add --draft 添加新条目", "INFO")

        again = input("\n  🔄 继续诊断新错误? (Y/n): ").strip().lower()
        if again == "n":
            break

    print(format_step("交互诊断结束"))
    print(f"  本次会话诊断了 {len([h for h in history if h[0]=='user'])} 个错误")


def _show_interactive_results(results, top_k=5):
    """显示交互模式的结果"""
    print(f"\n  📚 找到 {len(results)} 个匹配项:\n")
    for i, m in enumerate(results[:top_k], 1):
        conf = m.get("confidence", "?")
        icon = {"high": "🟢", "medium": "🟡", "low": "⚪"}.get(conf, "⚪")
        tag = " [RAG]" if m.get("rag_source") else ""
        print(f"  [{i}] {icon} {m['id']} — {m.get('title', '')}{tag}")
        print(f"      置信度: {conf} | 匹配度: {m.get('score', 0):.3f}")


def _show_detail(match):
    """显示单条匹配的详细信息"""
    print(f"\n{'═' * 60}")
    print(f"  📖 {match.get('id', '?')}: {match.get('title', '')}")
    print(f"{'═' * 60}")

    if match.get("rag_source"):
        print(f"\n  来源: CangjieCorpus → {match.get('rag_source', '')}")

    if match.get("root_cause"):
        print(f"\n  🔍 根因分析:")
        for line in match["root_cause"].split("\n"):
            print(f"    {line}")

    if match.get("solution"):
        print(f"\n  ✅ 解决方案:")
        for line in match["solution"].split("\n"):
            print(f"    {line}")

    if match.get("command"):
        print(f"\n  🛠 命令: {match['command']}")

    if match.get("rag_snippet"):
        print(f"\n  📄 文档片段:")
        for line in match["rag_snippet"].split("\n")[:8]:
            print(f"    {line}")

    print(f"\n{'═' * 60}")
