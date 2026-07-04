# cjson4cj

> cJSON v1.7.19 的仓颉语言（Cangjie）完整移植版

## 上游
- 仓库: https://github.com/DaveGamble/cJSON
- 版本: v1.7.19
- 许可证: MIT

## 模块映射 (G5 完备性)

| 上游模块 | 行数 | 仓颉模块 | 说明 |
|----------|------|----------|------|
| `cJSON.c` + `cJSON.h` | 3512 | `cjson4cj-core` | 类型树/解析/打印/构建/增删改/比较/内存 |
| `cJSON_Utils.c` + `cJSON_Utils.h` | 1569 | `cjson4cj-utils` | JSON Pointer/Path/Patch/MergePatch/Sort |
| `fuzzing/*.c` | 307 | `cjson4cj-fuzz` | AFL/libFuzzer 读入入口 |
| `test.c` | — | `cjson4cj-demo` | 端到端功能验证 |

## 构建
```bash
cjc-run.py build cjson4cj
```
