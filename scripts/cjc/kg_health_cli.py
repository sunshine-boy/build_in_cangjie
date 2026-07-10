"""cjc/kg_health_cli.py — A3 知识图谱健康度量: CLI 入口 (拆分阶段3: 自 kg_health.py 拆出)

机械拆分自 kg_health.py L297-409 (cmd_kg_health/_show_metrics/_show_lookups/_show_outcomes/_bar)。
下游 `from .kg_health import cmd_kg_health` (cjc-run.py) 经壳 re-export 透传不变。
依赖 kg_health_core 的 compute_metrics/_load_lookups/_load_outcomes。
"""
import sys

from .utils import print_status, format_step, log_json
from .kg_health_core import compute_metrics, _load_lookups, _load_outcomes


def cmd_kg_health(args: list) -> None:
    """CLI 入口: cjc-run.py kg-health [metrics|lookups|outcomes|reset]

    用法:
      cjc-run.py kg-health         显示三类健康度量
      cjc-run.py kg-health lookups 查看最近查询记录
      cjc-run.py kg-health outcomes 查看最近构建结果
    """
    subcmd = args[0] if args else "metrics"

    if subcmd == "metrics" or subcmd == "health":
        _show_metrics()
    elif subcmd == "lookups":
        _show_lookups()
    elif subcmd == "outcomes":
        _show_outcomes()
    else:
        print(f"未知子命令: {subcmd}")
        print("  用法: cjc-run.py kg-health [metrics|lookups|outcomes]")


def _show_metrics():
    """展示知识图谱健康度"""
    metrics = compute_metrics()

    print(format_step("📊 知识图谱健康度量"))
    print()

    # 覆盖率
    cov = metrics["coverage"]
    cov_bar = _bar(cov.get("rate", 0) * 100, 20)
    print(f"  1️⃣  覆盖率 (最近 {cov['total_lookups']} 次查询)")
    print(f"     {cov_bar}  {cov['matched_lookups']}/{cov['total_lookups']} 命中 ({cov['rate']*100:.1f}%)")
    if cov.get("missed_lookups", 0) > 0:
        print(f"     未命中: {cov['missed_lookups']} 次 (建议补充知识图谱)")
    print()

    # 衰减率
    dec = metrics["decay"]
    if dec["total_entries"] > 0:
        act_bar = _bar((dec["active_entries"] / max(dec["total_entries"], 1)) * 100, 20)
        print(f"  2️⃣  衰减率 (共 {dec['total_entries']} 个条目)")
        print(f"     {act_bar}  活跃 {dec['active_entries']} / 停滞 {dec['stagnant_entries']}")
        print(f"     低频条目占比: {dec['low_freq_ratio']*100:.1f}% ({dec['low_freq_entries']} 个 ≤2 次)")
        if dec.get("top_used"):
            print(f"     最常用 TOP 3:")
            for eid, v in dec["top_used"][:3]:
                print(f"       {eid}: 查询 {v['lookup_count']} 次 (最近: {v.get('last_lookup', '?')[:10]})")
        if dec.get("least_used"):
            print(f"     最久未用:")
            for eid, v in dec["least_used"][:3]:
                print(f"       {eid}: 最后查询 {v.get('last_lookup', '?')[:10]}")
    else:
        print(f"  2️⃣  衰减率: 无条目统计 (尚无查询数据)")
    print()

    # 准确率
    acc = metrics["accuracy"]
    acc_bar = _bar(acc.get("rate", 0) * 100, 20)
    print(f"  3️⃣  准确率 (最近 {acc['total_builds_with_matches']} 次有匹配的构建)")
    print(f"     {acc_bar}  成功 {acc['successful_builds']} / 失败 {acc['failed_builds']} ({acc['rate']*100:.1f}%)")
    if metrics.get("entry_accuracy"):
        print(f"     低准确率条目 (需复审):")
        for eid, ea in list(metrics["entry_accuracy"].items())[:5]:
            if ea["accuracy"] < 0.5:
                print(f"       {eid}: 查询 {ea['lookup_count']} 次, 命中 {ea['hit_count']} 次 ({ea['accuracy']*100:.0f}%)")
    print()

    log_json("kg_health", {
        "coverage_rate": cov["rate"],
        "stagnant_ratio": dec.get("stagnant_ratio", 0),
        "accuracy_rate": acc["rate"],
        "total_lookups": cov["total_lookups"],
        "total_entries": dec["total_entries"],
    })


def _show_lookups():
    """展示最近查询记录"""
    records = _load_lookups(limit=20)
    if not records:
        print_status("无查询记录", "INFO")
        return
    print(format_step("最近引擎查询"))
    for r in reversed(records):
        icon = "✅" if r.get("matched") else "❌"
        project = f" [{r.get('project', '?')}]" if r.get("project") else ""
        ids = ", ".join(r.get("match_ids", [])) if r.get("matched") else "-"
        print(f"  {icon} {r.get('timestamp', '?')[:19]}{project}")
        print(f"     错误: {r.get('error_preview', '')[:80]}")
        print(f"     匹配: {ids} ({r.get('match_count', 0)} 条)")
        print()


def _show_outcomes():
    """展示最近构建结果"""
    records = _load_outcomes(limit=20)
    if not records:
        print_status("无构建结果记录", "INFO")
        return
    print(format_step("最近构建结果"))
    for r in reversed(records):
        icon = "✅" if r.get("success") else "❌"
        ids = ", ".join(r.get("match_ids", [])) if r.get("match_ids") else "-"
        project = f"{r.get('project', '?')} v{r.get('version', '?')}"
        print(f"  {icon} {project} | 匹配: {ids} | engine: {'是' if r.get('engine_used') else '否'}")
    print()


def _bar(pct, width=20):
    """生成 ASCII 进度条"""
    filled = int(pct / 100 * width)
    return "█" * filled + "░" * (width - filled)
