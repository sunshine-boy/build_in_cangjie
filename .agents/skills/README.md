# CangjieSkills

仓颉通用程序开发 Skills,来自 [Cangjie-SIG/CangjieSkills](https://atomgit.com/Cangjie-SIG/CangjieSkills)。

本工程同步了以下分支,按分支存放于 `.agents/skills/<branch>/`:

| 分支 | 说明 | 知识库 |
|------|------|--------|
| `cangjie-1.0.5` | 仓颉 SDK 1.0.5 (cjnative) | `knowledge.sqlite3` (8.7MB) |
| `cangjie-1.1.3` | 仓颉 SDK 1.1.3 | `knowledge.sqlite3` (9.3MB) |

## 使用方式

```bash
# 同步指定分支 (技能内容进入 .agents/skills/<branch>/)
cjc-run.py skills sync --branch=cangjie-1.0.5
cjc-run.py skills sync --branch=cangjie-1.1.3

# 查看
cjc-run.py skills list                          # 按分支分组列出
cjc-run.py skills use cangjie-coding --branch=cangjie-1.1.3

# 注入 (默认使用激活分支, 可用 --branch 覆盖)
cjc-run.py skills inject <project> [version] [--branch=<分支>]
cjc-run.py skills resolve <project> [task] [--branch=<分支>]
```

激活分支通过环境变量 `CANGJIE_SKILLS_BRANCH` 指定,默认 `cangjie-1.0.5`
(与工程工具链版本 1.0.5 LTS+ 对齐)。

## 渐进披露

CangjieSkills 为单一渐进披露型技能 `cangjie-coding`:注入时提供 SKILL.md 全文
与知识库检索脚本入口,Agent 按需执行:

```text
python <skill-root>/scripts/search_docs.py --query "<符号>" --max-results 2
```

注意:检索脚本要求 Python ≥ 3.10 (`str | None` 语法),而本工程运行环境为
Python 3.9 —— 注入会自动附带脚本路径,实际检索由具备 3.10+ 环境的 Agent 调用。

> 历史说明:早期 README 曾指向 gitcode.com 镜像与 `cangjie-harmonyos-cbgSR-6.0.2.636-compatible`
> 分支,现统一改为 atomgit.com 官方仓库的 `cangjie-1.0.5` / `cangjie-1.1.3` 双分支。
