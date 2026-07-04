# CONTRIBUTING.md

## 贡献指南

### 角色定义

| 角色 | 权限 |
|------|------|
| **协作者**（默认）| 编译仓颉项目、提取知识、创建知识图谱草稿、创建功能分支 → PR |
| **主编** | 审核 PR、批准/拒绝、合并草稿到正式知识库、维护项目基础设施 |

### 贡献流程

```bash
# 1. 创建功能分支
git checkout -b feat/my-cangjie-project-1.0.0

# 2. 注册并构建项目
python3 cjc-run.py init my-namespace/my-project 1.0.0
python3 cjc-run.py build my-namespace/my-project 1.0.0

# 3. 如发现新错误模式，添加知识图谱
python3 cjc-run.py graph add --draft

# 4. 提交
git add archives/ knowledge/graph/draft/
git commit -m "feat: build my-project 1.0.0"
git push origin feat/my-cangjie-project-1.0.0

# 5. 创建 PR
```

### Commit 规范

遵循 [Conventional Commits](https://www.conventionalcommits.org/)：
- `feat:` 新项目构建
- `fix:` 知识图谱修正
- `docs:` 文档更新
- `knowledge:` 知识图谱条目新增

### 代码规范

#### Python import 约定

遵循"顶层导入核心，冷路径延迟加载"原则：

```
# ✅ 正确：核心依赖放在模块顶层
from .config import BUILD_STEPS, ARCHIVES_DIR
from .utils import print_status, run_cmd

# ✅ 正确：冷路径（except 分支、罕见条件）用函数级 import
def _step4_build(ctx):
    try:
        ...
    except Exception:
        from ..engine_v2 import match_error_v2  # 错误路径
        matches = match_error_v2(error_msg)

# ❌ 错误：不该把运行热路径的核心依赖放在函数内
def cmd_build(args):
    from .driver import _execute_step  # 每次调用都重复导入
```

| import 位置 | 适用场景 |
|-------------|---------|
| 模块顶层 | 核心依赖：`config`、`utils`、`driver.step`、`kg_index` |
| 函数内 — 冷路径 | `except` 分支、try 内的可选集成检查 |
| 函数内 — 循环规避 | 双向依赖模块（如 `agent_runner → driver`）|
