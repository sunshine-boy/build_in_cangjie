# {name}4cj

> {上游库} v{版本} 的仓颉语言（Cangjie）完整移植版

## 上游
- 仓库: {上游 repo URL}
- 版本: {上游版本}
- 许可证: {上游许可证}

## 模块映射 (G5 完备性)

| 上游模块 | 行数 | 仓颉模块 | 说明 |
|----------|------|----------|------|
| `{上游文件1}` | {行数} | `{name}4cj-core` | {功能描述} |
| `{上游文件2}` | {行数} | `{name}4cj-utils` | {功能描述} |
| `{上游文件3}` | {行数} | `{name}4cj-fuzz` | {功能描述} |
| `{上游 test}` | — | `{name}4cj-demo` | 端到端功能验证 |

## 构建

```bash
# 多模块项目: 选 demo 作构建入口, cjpm path 依赖连带编译静态库子包
cjc-run.py build {letter}/{name}4cj

# 或直接 cjpm
cd src/{name}4cj-demo
cjpm build
```

## 移植完成度

- {name}4cj-core: ✅ {N} 文件 {M} 行 {K} 公开 API (上游 {上游 API 数}, 全覆盖)
- {name}4cj-utils: ✅ ...
- {name}4cj-demo: ✅ 端到端验证 {用例数} 用例
- 总计: {总文件} 文件 {总行} 行 {总 API} 公开 API vs 上游 {上游 API}, 完成率 100%
