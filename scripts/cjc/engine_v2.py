"""
cjc/engine_v2.py - 错误匹配引擎 CLI + 交互层
=============================================
从原 engine_v2.py 拆分 (P0-2): CLI 入口 cmd_engine_v2 + 交互式诊断 TUI (E3)。
引擎核心 (8 个匹配函数 + RAG 兜底 + match_error_v2) 已拆至 engine_core.py,
下游应 from .engine_core import match_error_v2 (避免连带加载本 CLI 层)。

依赖: L0 (utils) + L2 (engine_core)
"""
import sys

from .utils import print_status, format_step
from .engine_core import match_error_v2


def cmd_engine_v2(args: list) -> None:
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
        print("─" * 50)
        error_msg = input("  📝 请输入错误消息: ").strip()

        if error_msg.lower() in ("quit", "q", "exit"):
            print_status("退出交互模式", "INFO")
            break

        if not error_msg:
            continue

        history.append(("user", error_msg))
        results = match_error_v2(error_msg, enable_rag=enable_rag)

        high_conf = sum(1 for r in results if r.get("confidence") == "high")
        medium_conf = sum(1 for r in results if r.get("confidence") == "medium")

        if results and (high_conf > 0 or medium_conf > 1):
            _show_interactive_results(results)
            choice = input("\n  💡 查看详情? (输入编号 1-N, 或回车继续): ").strip()
            if choice.isdigit():
                idx = int(choice) - 1
                if 0 <= idx < len(results):
                    _show_detail(results[idx])
            again = input("\n  🔄 继续诊断新错误? (Y/n): ").strip().lower()
            if again == "n":
                break
            continue

        if results:
            print_status(f"匹配度不足 (高置信度: {high_conf}), 尝试补充上下文", "INFO")
            _show_interactive_results(results[:3])
        else:
            print_status("未匹配到知识条目", "WARN")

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

        again = input("\n  �🔄 继续诊断新错误? (Y/n): ").strip().lower()
        if again == "n":
            break

    print(format_step("交互诊断结束"))
    print(f"  本次会话诊断了 {len([h for h in history if h[0]=='user'])} 个错误")


def _show_interactive_results(results, top_k=5) -> None:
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
