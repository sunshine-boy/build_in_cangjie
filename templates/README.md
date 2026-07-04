# 项目模板

本目录提供仓颉项目的脚手架模板，供 `cjc-run.py init` 创建项目时参考。

> 当前 `init` 命令会自动生成 `manifest.yaml` + `patches/packaging/reports/` 目录结构，
> 模板用于**人工新建项目**或**参考 cjpm.toml 配置**时复制使用。

## 可用模板

| 模板目录 | 用途 | 包含文件 |
|----------|------|----------|
| `cjpm-lib/` | 仓颉库项目 | cjpm.toml + src/ + test/ + .gitignore |
| `cjpm-cli/` | 仓颉 CLI 工具 | cjpm.toml + src/main.cj + .gitignore |
| `cjpm-ffi/` | 仓颉 FFI 绑定项目 | cjpm.toml + src/ + native/ + .gitignore |
| `porting/` | **移植范式** (C/C++/Rust/Go/Java → Cangjie) | manifest/README/notes 模板 + cjpm static/executable 模板 + 范式说明 |

## 使用方式

```bash
# 复制库模板作为新项目骨架
cp -r templates/cjpm-lib archives/m/mynewlib4cj/1.0.0/src

# 或参考 cjpm.toml 字段后手动创建
cat templates/cjpm-lib/cjpm.toml
```

## 模板规范

- 遵循 `SKILL.md §1 R11`：仓颉适配项目必须命名为 `{library_name}4cj`
- 遵循 `SKILL.md §1 R12`：源码归档在 `archives/{letter}/{name}4cj/{version}/src/`
- `cangjie_version` 统一 `1.0.5` LTS
