# 运维与集成指南

## Magic-CLI 集成

在 Magic-CLI 中通过自然语言触发 build_in_cangjie:

```bash
# 生成 Magic-CLI 触发提示词
python3 cjc-run.py agent magic-cli example/hello-cangjie 1.0.0

# 然后在 Magic-CLI 中输入:
> 加载 build_in_cangjie 的 SKILL.md，然后帮我构建仓颉项目 example/hello-cangjie v1.0.0
```

## ACEHarness 工作流集成

将 build_in_cangjie 作为 ACEHarness 工作流的一个步骤:

```bash
# 生成工作流步骤定义
python3 cjc-run.py agent aceharness example/hello-cangjie 1.0.0
```

输出为 JSON，可直接嵌入 ACEHarness 的 workflow 配置中。

## Cangjie Magic Agent 集成

生成完整的 Agent Prompt:

```bash
python3 cjc-run.py agent gen-prompt example/hello-cangjie 1.0.0
```

生成的 Prompt 包含: 角色定义、当前状态、任务步骤、SKILL 规则摘要、命令速查。

## cj-pkgs 预编译包管理

```bash
# 一键安装预编译包
sh cj-pkgs/install.sh example/hello-cangjie 1.0.0

# 上传新包
cd cj-pkgs
python3 release-manager upload packages/

# 列出可用包
python3 release-manager list
```

## 批量构建

```bash
# 计划
python3 cjc-run.py dispatch plan proj1 proj2 proj3 --parallel 2

# 执行 (并行)
python3 cjc-run.py dispatch run proj1 proj2 proj3 --parallel 2 --report

# 查看状态
python3 cjc-run.py dispatch status proj1 proj2 proj3
```

## 故障恢复

```bash
# 从断点恢复单个项目
python3 cjc-run.py build example/hello-cangjie 1.0.0 --resume-from=Step4

# 查看错误匹配
python3 cjc-run.py engine "unresolved reference"
python3 cjc-run.py engine "library not valid" --platform=macos

# 平台检测
python3 cjc-run.py platform all
```
