"""cjc/auto_learn_cli.py — A2 自动学习闭环: CLI 入口 (拆分阶段3: 自 auto_learn.py 拆出)

机械拆分自 auto_learn.py L404-485 (cmd_auto_learn/_print_pending_misses/_print_auto_drafts)。
下游 `from .auto_learn import cmd_auto_learn` (cjc-run.py) 经壳 re-export 透传不变。
依赖 auto_learn_core 的 _AUTO_LEARN_DIR/_summarize_error + config.GRAPH_DIR + io_helpers.load_json/load_yaml。
"""
import os
import sys
import re
import json

from .config import GRAPH_DIR
from .utils import print_status, format_step, log_json
from .io_helpers import load_json, load_yaml
from .auto_learn_core import _AUTO_LEARN_DIR, _summarize_error, get_step_errors_stats, _STEPS_AUTO_LEARN_DIR


def cmd_auto_learn(args: list) -> None:
    """CLI 入口: cjc-run.py auto-learn [list|drafts|promote]

    用法:
      cjc-run.py auto-learn list       列出所有待处理的 miss 记录
      cjc-run.py auto-learn drafts     列出所有自动生成的草稿
    """
    if not args:
        print(format_step("自动学习闭环"))
        _print_pending_misses()
        print()
        _print_auto_drafts()
        return

    subcmd = args[0]

    if subcmd == "list":
        _print_pending_misses()
    elif subcmd == "drafts":
        _print_auto_drafts()
    elif subcmd == "stats":
        _print_step_stats()
    else:
        print(f"未知子命令: {subcmd}")
        print("  用法: cjc-run.py auto-learn [list|drafts|stats]")


def _print_pending_misses():
    """列出所有待处理的 miss 记录"""
    if not os.path.isdir(_AUTO_LEARN_DIR):
        print_status("无待处理的 miss 记录", "INFO")
        return

    count = 0
    for root, dirs, files in os.walk(_AUTO_LEARN_DIR):
        if "miss.json" in files:
            try:
                data = load_json(os.path.join(root, "miss.json"))
                project = data.get("project_id", "?")
                version = data.get("version", "?")
                error_preview = _summarize_error(data.get("error_msg", ""), 60)
                print_status(f"{project} v{version}: {error_preview}", "WARN")
                count += 1
            except (json.JSONDecodeError, OSError, TypeError) as e:
                log_json("auto_learn_warn", {"action": "list_miss", "file": os.path.join(root, "miss.json"), "error": str(e)})
                continue

    if count == 0:
        print_status("无待处理的 miss 记录", "INFO")
    else:
        print_status(f"共 {count} 条待处理 (下次构建成功后将自动生成草稿)", "INFO")


def _print_auto_drafts():
    """列出所有自动生成的草稿"""
    draft_dir = os.path.join(GRAPH_DIR, "draft")
    if not os.path.isdir(draft_dir):
        print_status("无草稿", "INFO")
        return

    import re
    drafts = []
    for f in os.listdir(draft_dir):
        m = re.match(r'^(DRAFT-\d+)\.kv$', f)
        if m:
            try:
                data = load_yaml(os.path.join(draft_dir, f))
                if data.get("auto_learn"):
                    drafts.append((m.group(1), data))
            except Exception as e:
                # load_yaml 内部 yaml.YAMLError 不可控, 保留 broad 但加日志
                log_json("auto_learn_warn", {"action": "list_draft", "file": f, "error": str(e)})
                continue

    if not drafts:
        print_status("无自动生成的草稿", "INFO")
        return

    print_status(f"自动生成的草稿 ({len(drafts)} 条):", "INFO")
    for draft_id, data in sorted(drafts):
        title = data.get("title", "?")
        source = f"{data.get('source_project', '?')} v{data.get('source_version', '?')}"
        print(f"    {draft_id} — {title}")
        print(f"      来源: {source}")
        print(f"      确认: cjc-run.py graph promote {draft_id} [目标ID]")


def _print_step_stats():
    """打印各步骤自动学习统计"""
    stats = get_step_errors_stats()
    if not stats:
        print_status("无步骤错误记录", "INFO")
        return
    print(format_step("各步骤自动学习统计"))
    print(f"\n  {'步骤':<10} {'项目数':<10} {'版本数':<10}")
    print(f"  {'-'*10} {'-'*10} {'-'*10}")
    for step in sorted(stats.keys()):
        s = stats[step]
        print(f"  {step:<10} {s['projects']:<10} {s['versions']:<10}")
    print(f"\n  总记录: {sum(s['versions'] for s in stats.values())} 条")
