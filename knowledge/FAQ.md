# FAQ — 常见问题

## 安装与启动

### Q: 提示 `ModuleNotFoundError: No module named 'yaml'`
**A**: 安装依赖: `pip install pyyaml`

### Q: `cjpm` 命令不存在
**A**: 确保仓颉工具链已安装并在 PATH 中。参考 [cangjie-lang.cn](https://cangjie-lang.cn/download/)

### Q: macOS 上 `dylib` 加载失败
**A**: 运行 `sudo xattr -rd com.apple.quarantine ~/.cangjie`

## 构建执行

### Q: 构建中断了怎么恢复？
**A**: 使用 `--resume-from=StepN`:
```bash
python3 cjc-run.py build example/my-app 1.0.0 --resume-from=Step4
```

### Q: 如何跳过某些步骤？
**A**: 目前 10 步管线必须完整执行。可以通过 `--resume-from` 跳过已通过的步骤。

### Q: 如何指定使用哪个 LLM 模型？
**A**: 在 `manifest.yaml` 的 `build_config.model` 中配置，或在 `.env` 中设置 `API_MODEL`。

## 知识图谱

### Q: 如何添加新的错误模式？
**A**: 使用交互式命令:
```bash
python3 cjc-run.py graph add --draft
```

### Q: 引擎匹配不到我的错误怎么办？
**A**: 先添加草稿条目，提供解决方案后提交 PR。引擎会优先生效。

## 预编译包

### Q: 如何安装预编译包？
**A**: 
```bash
# 本地安装 (从 cj-pkgs/packages/ 自动查找)
cjc-run.py cj-pkgs install hello4cj

# 指定版本
cjc-run.py cj-pkgs install hello4cj 1.0.0

# 从远程 AtomGit Releases 下载
cjc-run.py cj-pkgs install hello4cj --source=atomgit

# 或使用简写
cjc-run.py install hello4cj
```

### Q: 如何发布自己的预编译包？
**A**: 构建后自动复制到 cj-pkgs/packages/:
```bash
# 1. 构建并打包 (自动推送到本地 cj-pkgs)
cjc-run.py build hello4cj 1.0.0

# 2. 推送到远程 cj-pkgs 仓库
cjc-run.py cj-pkgs git-push --push

# 或手动复制
cp archives/*/hello4cj/1.0.0/packaging/*.tar.gz ../cj-pkgs/packages/
```

## 多平台

### Q: 如何在 HarmonyOS 上编译？
**A**: 
1. 配置 `DEVECO_DIR` 环境变量
2. 使用 `cjc-run.py platform all` 检查环境
3. 在 cjpm.toml 中添加 `[target.aarch64-linux-ohos]`

### Q: 交叉编译提示工具链缺失？
**A**: 检查 `DEVECO_DIR` 指向正确的 DevEco Studio 安装目录，确保 SDK 已下载。
