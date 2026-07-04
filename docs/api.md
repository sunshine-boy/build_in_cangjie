# Python API 参考

> 自动生成时间: 2026-07-04
>
> 本文档覆盖 `scripts/cjc/` 下所有模块的公开函数（非 `_` 前缀）。
> 各模块可通过 `from cjc.<module> import <function>` 方式导入使用。

---

## 使用方式

```python
# 将 scripts/ 加入 sys.path
import sys
sys.path.insert(0, "path/to/build_in_cangjie/scripts")

# 导入所需模块
from cjc.engine_v2 import match_error_v2
from cjc.kg_index import load_index
from cjc.verify import run_verify
```

或通过 `pyproject.toml` 安装后直接导入：

```bash
pip install -e .
```

```python
from cjc.engine_v2 import match_error_v2
```

---

## 模块索引

| 模块 | 核心功能 | CLI 入口 |
|------|---------|----------|
| `auto_fix` | AI 自动修复建议 | `cjc-run.py auto-fix` |
| `auto_learn` | 引擎未命中错误自动学习 | `cjc-run.py auto-learn` |
| `cache` | 构建缓存 (哈希/增量) | — |
| `config` | 全局常量与配置 | — |
| `corpus_rag` | CangjieCorpus RAG 检索 | `cjc-run.py corpus` |
| `dispatch_v2` | 批量并行构建调度 | `cjc-run.py dispatch` |
| `driver` | 11 步构建管线引擎 | `cjc-run.py build` |
| `engine_v2` | 五阶段错误匹配引擎 | `cjc-run.py engine` |
| `finish` | 6 步收尾归档 | `cjc-run.py finish` |
| `kg_index` | 知识图谱索引加载 | — |
| `kg_cluster` | 知识条目聚类 | `cjc-run.py kg-cluster` |
| `kg_health` | 知识图谱健康度量 | `cjc-run.py kg-health` |
| `package_builder` | 打包归档 (Strip/SHA256/SBOM) | `cjc-run.py package` |
| `patch_pipeline` | 补丁生成/管理/应用 | `cjc-run.py refresh-patch` |
| `platform` | 多平台检测与配置 | `cjc-run.py platform` |
| `pre_scan` | 预构建风险扫描 | `cjc-run.py pre-scan` |
| `registry` | 项目注册与状态管理 | `cjc-run.py init` / `status` |
| `remote_cache` | 远程构建缓存 | `cjc-run.py cache` |
| `utils` | 通用工具函数 | — |
| `vector_recall` | 向量召回引擎 | — |
| `verify` | G0-G5 质量门禁 | `cjc-run.py verify-build` |
| `workflow_checks` | W1-W5 工作流合规 | `cjc-run.py workflow-check` |
| `build_metrics` | 构建耗时分析与预测 | `cjc-run.py metrics` |
| `agent_runner` | AI Agent 协作框架 | `cjc-run.py agent` |
| `agent_memory` | Agent 经验持久化 | `cjc-run.py agent memory` |

---

## cjc.config — 全局配置

```python
from cjc.config import (
    BUILD_STEPS,      # OrderedDict: Step1 → Step10 步骤定义
    ARCHIVES_DIR,     # str: archives/ 目录路径
    GRAPH_DIR,        # str: knowledge/graph/ 目录路径
    CJPM_CMD,         # str: cjpm 命令
    CJC_CMD,          # str: cjc 命令
    QUALITY_GATES,    # list: ["G0", "G1", "G2", "G3", "G4", "G5"]
    LLM_API_KEY,      # str: LLM API Key (从环境变量读取)
    LLM_MODEL,        # str: 模型名 (默认 gpt-4o-mini)
    LLM_ENDPOINT,     # str: API 端点
    REMOTE_CACHE_URL, # str: 远程缓存 URL
)
```

---

## cjc.utils — 通用工具

```python
from cjc.utils import (
    run_cmd,            # 执行命令 (防注入, 无 shell=True)
    print_status,       # 格式化状态输出
    format_step,        # 格式化步骤标题
    timestamp,          # 获取当前时间戳字符串
    log_json,           # JSON Lines 结构化日志
    print_handoff,      # HANDOFF 中断块输出
    load_yaml,          # 加载 YAML
    save_yaml,          # 保存 YAML
    load_json,          # 加载 JSON
    save_json,          # 保存 JSON
    save_text,          # 保存文本文件
    load_text,          # 加载文本文件
    http_get,           # HTTP GET (统一超时/重试)
    http_put,           # HTTP PUT
    http_head,          # HTTP HEAD
    enable_json_logging, # 启用 JSON Lines 日志
    load_build_context,  # 加载构建上下文
    save_build_context,  # 保存构建上下文
    check_tool,         # 检查工具可用性
    _safe_extractall,   # 安全解压 tar
)
```

### run_cmd

```python
def run_cmd(
    cmd: str | list[str],
    cwd: str | None = None,
    timeout: int | None = None,
    capture: bool = True,
) -> dict:
    """执行命令并返回结果。

    使用 shlex.split 防注入，无 shell=True。
    返回: {"success": bool, "returncode": int, "stdout": str, "stderr": str}
    """
```

---

## cjc.engine_v2 — 五阶段错误匹配引擎

### match_error_v2

```python
def match_error_v2(
    error_msg: str,
    platform: str | None = None,
    enable_rag: bool = False,
) -> list[dict]:
    """五阶段错误匹配 + RAG 兜底。

    参数:
        error_msg: 编译器错误消息
        platform: 目标平台 (macos/linux/windows/harmonyos)
        enable_rag: 是否启用 CorpusRAG 兜底

    返回:
        [{"id": str, "title": str, "confidence": str,
          "solution": str, "category": str, "rag_source": bool}, ...]

    用法:
        from cjc.engine_v2 import match_error_v2
        matches = match_error_v2("unresolved reference to std.collection",
                                 platform="linux", enable_rag=True)
        for m in matches[:3]:
            print(f"{m['confidence']}: {m['title']} → {m['solution']}")
    """
```

---

## cjc.kg_index — 知识图谱索引

### load_index

```python
def load_index() -> list[dict]:
    """加载知识图谱主索引 (index.tsv)。

    返回每个条目包含 headers 对应字段的 dict 列表。
    典型字段: id, category, title, severity, solution, platform, keywords

    用法:
        from cjc.kg_index import load_index
        entries = load_index()
        compile_entries = [e for e in entries if e.get("category") == "compile"]
        print(f"编译类条目: {len(compile_entries)}")
    """
```

---

## cjc.verify — 质量门禁

### run_verify

```python
def run_verify(
    project_id: str,
    version: str,
    ver_path: str,
    manifest: dict,
    check_g5: bool = True,
) -> dict[str, dict]:
    """运行 G0-G5 质量门禁验证。

    参数:
        project_id: 项目标识 (如 "m/markdown4cj")
        version: 版本号
        ver_path: 版本目录路径
        manifest: manifest.yaml 内容
        check_g5: 是否执行 G5 检查

    返回:
        {"G0": {"status": "pass"/"fail"}, "G1": {...}, ..., "G5": {...}}

    用法:
        from cjc.verify import run_verify
        results = run_verify("m/markdown4cj", "1.0.0",
                             "/path/to/ver", manifest)
        if all(r.get("status") == "pass" for r in results.values()):
            print("全部门禁通过")
    """
```

---

## cjc.package_builder — 打包归档

### build_package

```python
def build_package(
    project_id: str,
    version: str,
    ver_path: str,
    manifest: dict,
    src_dir: str | None = None,
) -> dict | None:
    """构建增强打包产物 (Strip + SHA256 + CycloneDX SBOM)。

    返回:
        {"name": str, "path": str, "size": int, "sha256": str,
         "platform": str, "arch": str, "artifacts": int, ...}

    用法:
        from cjc.package_builder import build_package
        result = build_package("m/markdown4cj", "1.0.0",
                               ver_path, manifest, src_dir)
        print(f"打包完成: {result['name']} ({result['size']} bytes)")
    """
```

---

## cjc.driver — 构建管线

### cmd_build

```python
def cmd_build(args: list[str]) -> None:
    """完整 11 步构建管线。

    参数:
        args: ["<project_id>", "[version]", "[--resume-from=StepN]"]

    用法:
        from cjc.driver import cmd_build
        cmd_build(["m/markdown4cj", "1.0.0"])
    """
```

### step — 注册装饰器

```python
from cjc.driver import step

@step("StepX")
def my_custom_step(ctx: dict) -> None:
    """自定义步骤，自动注册到管线"""
    print_status("执行自定义步骤...")
```

---

## cjc.cache — 构建缓存

```python
from cjc.cache import (
    compute_src_hash,       # 计算源码目录哈希
    check_cache,            # 检查构建缓存
    save_cache,             # 保存构建缓存
    step_incremental_hash,  # 计算步骤增量哈希
    check_step_incremental, # 检查步骤可跳过
    save_step_incremental,  # 标记步骤完成
)
```

---

## cjc.auto_fix — AI 自动修复

### generate_fix

```python
def generate_fix(
    error_msg: str,
    context_text: str = "",
    kg_matches: list[dict] | None = None,
) -> dict:
    """生成修复建议。

    参数:
        error_msg: 编译错误消息
        context_text: 上下文 (源码/日志)
        kg_matches: 知识图谱匹配结果 (作为参考)

    返回:
        {"success": bool, "fix": str, "source": str, "model": str}

    用法:
        from cjc.auto_fix import generate_fix
        result = generate_fix("unresolved reference", kg_matches=matches)
        if result["success"]:
            print(result["fix"])
    """
```

---

## cjc.patch_pipeline — 补丁管线

```python
from cjc.patch_pipeline import (
    backup_source,      # 构建前备份源码
    generate_patches,   # 构建后生成补丁
    apply_patches,      # 应用补丁
    check_patches,      # 检查补丁状态
    list_patches,       # 列出补丁
    detect_patch_conflicts,  # 检测补丁冲突
)
```

---

## cjc.parallel — 并行执行

```python
from cjc.parallel import (
    run_parallel_group,  # 并行执行一组步骤
    execute_step_safe,   # 安全执行单步骤 (sys.exit → 返回结果)
)
```

---

## cjc.pre_scan — 预扫描检查

```python
from cjc.pre_scan import run_pre_scan

def run_pre_scan(project_id, version, ver_path, manifest, src_dir) -> list[dict]:
    """运行完整预扫描。

    返回: [{"rule": str, "severity": "error"/"warning", "message": str}, ...]
    """
```

---

## cjc.platform — 平台检测

```python
from cjc.platform import (
    detect_platform,         # 自动检测当前平台
    get_platform_config,     # 获取平台完整配置
    run_platform_scan,       # 平台特异性扫描
    generate_cross_compile_config,  # 生成交叉编译配置
)
```

---

## cjc.verify — 质量门禁参考

```python
from cjc.verify import run_verify

# 返回格式
{
    "G0": {"status": "pass", "detail": {"cached": bool, "src_hash": str}},
    "G1": {"status": "pass", "detail": {"has_target_dir": bool, "has_products": bool}},
    "G2": {"status": "pass"},
    "G3": {"status": "pass" / "partial" / "pending", "detail": {"platforms": [...]}},
    "G4": {"status": "pass", "detail": {"missing_fields": [], "notes_exists": bool}},
    "G5": {"status": "pass" / "fail" / "skipped", "detail": {...}},
}
```

---

## cjc.kg_cluster — 知识聚类

```python
from cjc.kg_cluster import (
    preload_for_project,     # 为新项目预加载相关条目
    compute_clusters,        # 余弦相似度聚类
    get_similar_entries,     # 返回相似条目
    query_relevant_entries,  # 按文本查询相关条目
)
```

---

## cjc.kg_health — 健康度量

```python
from cjc.kg_health import (
    record_lookup,          # 记录引擎查询
    record_build_outcome,   # 记录构建结果
    compute_metrics,        # 计算三类健康指标
)
```

---

## cjc.remote_cache — 远程缓存

```python
from cjc.remote_cache import (
    check_remote_cache,  # 检查远程缓存
    push_remote_cache,   # 推送至远程
    pull_remote_cache,   # 从远程拉取
)
```

---

## cjc.agent_runner — Agent 协作

```python
from cjc.agent_runner import execute_and_report
from cjc.agent_spawn import generate_subagent_context
from cjc.agent_collect import collect_and_check

# 生成子Agent上下文
context = generate_subagent_context("m/markdown4cj", "1.0.0")

# 执行并上报结果
result = execute_and_report("m/markdown4cj", "1.0.0")

# 汇总检查质量
report = collect_and_check(auto_rework=True)
```

---

## cjc.dispatch_v2 — 批量调度

```python
from cjc.dispatch_v2 import cmd_dispatch_v2
from cjc.dispatch_executor import _build_single
from cjc.dispatch_report import generate_atomcode_tasklist

# 生成 AtomCode 子任务清单
content = generate_atomcode_tasklist([
    {"id": "m/json4cj", "version": "1.0.0"},
    {"id": "m/yaml4cj", "version": "0.1.0"},
])
```

---

## cjc.build_metrics — 构建指标

```python
from cjc.build_metrics import (
    record_build,          # 记录构建耗时
    generate_report,       # 生成性能报告
    detect_anomalies,      # 检测异常变慢
    estimate_project_size, # 估算项目规模
    predict_duration,      # 预测构建耗时
    parallel_efficiency_report,  # 并行效率分析
)
```

---

## cjc.vector_recall — 向量召回

```python
from cjc.vector_recall import (
    get_vector_index,   # 获取向量索引 (懒加载)
    vector_recall,      # 向量召回 top-K
    rebuild_vector_cache,  # 重建缓存
)
```

---

## 模块依赖关系

```
utils / config ─── 基础层 (零依赖)
    │
    ├── kg_index ────────────── 知识图谱索引 (叶节点)
    ├── cache / parallel ────── 构建缓存与并行
    ├── platform ────────────── 平台检测
    │
    ├── pre_scan ────────────── 预扫描
    ├── engine_v2 ───────────── 错误匹配引擎
    │   └── corpus_rag ──────── RAG 兜底
    │   └── vector_recall ───── 向量召回
    │
    ├── driver (steps/) ─────── 11 步管线
    ├── verify ──────────────── 质量门禁
    ├── package_builder ─────── 打包
    ├── finish ──────────────── 收尾
    │
    ├── dispatch_v2 ─────────── 批量调度
    ├── agent_runner ────────── Agent 协作
    ├── auto_fix ────────────── AI 修复
    ├── auto_learn ──────────── 自动学习
    │
    └── build_metrics ───────── 构建指标
```

---

## 常见使用场景

### 场景 1：已知编译错误，查询知识图谱

```python
from cjc.engine_v2 import match_error_v2
from cjc.kg_index import load_index

# Step 1: 加载索引
entries = load_index()
print(f"知识图谱共 {len(entries)} 条")

# Step 2: 匹配错误
matches = match_error_v2(
    "unresolved reference to std.collection.HashMap",
    platform="linux",
    enable_rag=True,
)
if matches:
    m = matches[0]
    print(f"[{m['confidence']}] {m['title']}")
    print(f"  方案: {m['solution']}")
```

### 场景 2：构建 + 验证 + 打包

```python
from cjc.driver import cmd_build
from cjc.verify import run_verify
from cjc.package_builder import build_package

# 完整流程
cmd_build(["my-project", "1.0.0"])
results = run_verify("my-project", "1.0.0", ver_path, manifest)
if all(r["status"] == "pass" for r in results.values()):
    pkg = build_package("my-project", "1.0.0", ver_path, manifest, src_dir)
    print(f"打包完成: {pkg['name']}")
```

### 场景 3：批量调度多个项目

```python
from cjc.dispatch_v2 import cmd_dispatch_v2

cmd_dispatch_v2(["run", "m/proj-a", "m/proj-b", "--parallel=2", "--verify", "--report"])
```
