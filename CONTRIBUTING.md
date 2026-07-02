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
