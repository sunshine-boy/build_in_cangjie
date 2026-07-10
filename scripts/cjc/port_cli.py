"""cjc/port_cli.py — D2 TPC 移植: CLI 入口 (拆分阶段2: 自 port.py 拆出)

机械拆分自 port.py L536-649 (cmd_port/_cmd_port_list)。
下游 `from .port import cmd_port` 经壳 re-export 透传 (cjc-run.py 等入口不改)。
依赖 port_analysis 的 _find_latest_analysis/analyze_repo/list_ports + port_skeleton 的 generate_scaffold。
"""
import sys

from .utils import print_status, format_step
from .port_analysis import analyze_repo, _find_latest_analysis, list_ports
from .port_skeleton import generate_scaffold


# ================================================================
#  CLI
# ================================================================

def cmd_port(args: list) -> None:
    """CLI 入口: cjc-run.py port analyze|scaffold|plan|list

    用法:
      cjc-run.py port analyze <git-url>        分析远程仓库结构
      cjc-run.py port scaffold <project> [version]  从分析生成移植脚手架
      cjc-run.py port plan <project> [version]  生成 G5 映射表 + TODO
      cjc-run.py port list                      列出所有移植项目
    """
    if not args:
        print("用法: cjc-run.py port analyze|scaffold|plan|list")
        print()
        print("  port analyze <git-url>          分析 Java/Kotlin 仓库结构")
        print("  port scaffold <project>          生成 .cj 脚手架文件")
        print("  port plan <project>              生成 G5 映射表 + TODO 清单")
        print("  port list                        列出移植项目")
        print()
        print("示例:")
        print("  cjc-run.py port analyze https://github.com/FasterXML/jackson-core")
        print("  cjc-run.py port scaffold example/jackson4cj")
        print("  cjc-run.py port plan example/jackson4cj")
        sys.exit(1)

    subcmd = args[0]

    if subcmd == "analyze":
        if len(args) < 2:
            print("用法: cjc-run.py port analyze <git-url>")
            return
        analyze_repo(args[1])

    elif subcmd == "scaffold":
        if len(args) < 2:
            print("用法: cjc-run.py port scaffold <project> [version]")
            return
        project_id = args[1]
        # 查找最近的分析结果
        analysis = _find_latest_analysis(project_id)
        if analysis:
            generate_scaffold(project_id, analysis)
        else:
            print_status(f"未找到分析数据, 请先运行 port analyze", "ERROR")

    elif subcmd == "plan":
        if len(args) < 2:
            print("用法: cjc-run.py port plan <project> [version]")
            return
        project_id = args[1]
        # 重新生成 G5 映射表
        analysis = _find_latest_analysis(project_id)
        if analysis:
            generate_scaffold(project_id, analysis)
            print_status(f"G5 映射表已生成/更新", "OK")

    elif subcmd == "list":
        _cmd_port_list()

    else:
        print(f"未知子命令: {subcmd}")


def _cmd_port_list():
    """列出移植项目"""
    ports = list_ports()
    if not ports:
        print_status("无移植项目", "INFO")
        print("  使用 cjc-run.py port analyze <git-url> 开始")
        return

    print(format_step(f"TPC 移植项目 ({len(ports)} 个)"))
    print()
    for p in ports:
        tag = " ✅ 有 G5 映射" if p.get("has_mapping") else " ⬚ 待分析" if p.get("pending_analysis") else " 📋 待映射"
        print(f"  {p['id']}{tag}")
    print()
    print(f"  分析:   cjc-run.py port analyze <git-url>")
    print(f"  脚手架: cjc-run.py port scaffold <project>")
    print(f"  映射:   cjc-run.py port plan <project>")
