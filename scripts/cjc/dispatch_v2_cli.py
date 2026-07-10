"""cjc/dispatch_v2_cli.py - Phase 3 增强版批量调度: CLI 入口 (拆分阶段3: 自 dispatch_v2.py 拆出)

机械拆分自 dispatch_v2.py L51-116 (cmd_dispatch_v2)。
下游 `from cjc.dispatch_v2 import cmd_dispatch_v2` (cjc-run.py) 经壳 re-export 透传不变。
依赖 dispatch_v2_core 的 _DISPATCH_STRATEGIES 注册表。
"""
import sys

from .dispatch_v2_core import _DISPATCH_STRATEGIES


def cmd_dispatch_v2(args: list) -> None:
    """CLI 入口: cjc-run.py dispatch plan|run|status <proj1> [proj2...]

    新参数:
      --parallel <N>     并行度 (默认 2)
      --report           生成批量报告
      --verify           构建后自动运行质量门禁检查 (默认 off)
      --max-retries <N>  质量不达标最大重试次数 (默认 3, 需 --verify)
      --tasklist         生成 AtomCode 子任务清单
      --tasklist-output <path>  子任务清单输出路径
      --remote <hosts>   远程主机列表 (逗号分隔), C2 分布式构建
    """
    if not args:
        print("用法: cjc-run.py dispatch plan|run|status <proj1> [proj2...]")
        print("选项: --parallel=N  --report  --verify  --max-retries=N  --tasklist  --remote=host1,host2")
        print()
        print("示例:")
        print("  cjc-run.py dispatch plan json4cj yaml4cj zip4cj --parallel=2")
        print("  cjc-run.py dispatch run  json4cj yaml4cj --verify --max-retries=3 --report")
        print("  cjc-run.py dispatch run  json4cj yaml4cj --remote=node1,node2 --parallel=4")
        print("  cjc-run.py dispatch run  json4cj yaml4cj --tasklist --tasklist-output=./tasks.md")
        sys.exit(1)

    cmd = args[0]
    ctx = {
        "cmd": cmd,
        "projects": [],
        "parallel": 2,
        "generate_report": False,
        "do_verify": False,
        "max_retries": 3,
        "do_tasklist": False,
        "tasklist_output": None,
        "remote_hosts": [],  # C2: 远程主机列表
    }

    for a in args[1:]:
        if a.startswith("--parallel="):
            ctx["parallel"] = int(a.split("=")[1])
        elif a == "--report":
            ctx["generate_report"] = True
        elif a == "--verify":
            ctx["do_verify"] = True
        elif a.startswith("--max-retries="):
            ctx["max_retries"] = int(a.split("=")[1])
        elif a == "--tasklist":
            ctx["do_tasklist"] = True
        elif a.startswith("--tasklist-output="):
            ctx["tasklist_output"] = a.split("=", 1)[1]
            ctx["do_tasklist"] = True
        elif a.startswith("--remote="):
            hosts_str = a.split("=", 1)[1]
            ctx["remote_hosts"] = [h.strip() for h in hosts_str.split(",") if h.strip()]
        else:
            ctx["projects"].append(a)

    if not ctx["projects"]:
        print("请指定至少一个项目")
        sys.exit(1)

    # ─── 策略分发 (Strategy 模式 P1-a) ─────────────────────────
    strategy = _DISPATCH_STRATEGIES.get(cmd)
    if strategy is None:
        print(f"未知子命令: {cmd} (可用: {', '.join(sorted(_DISPATCH_STRATEGIES.keys()))})")
        sys.exit(1)
    strategy(ctx)
