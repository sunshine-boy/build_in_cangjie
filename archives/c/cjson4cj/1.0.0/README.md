# cjson4cj

> cJSON v1.7.19 的仓颉语言（Cangjie）完整移植版

## 上游
- 仓库: https://github.com/DaveGamble/cJSON
- 版本: v1.7.19
- 许可证: MIT

## 模块映射 (G5 完备性)

| 上游模块 | 行数 | 仓颉文件 | 说明 |
|----------|------|----------|------|
| `cJSON.c` + `cJSON.h` | 3512 | `src/types.cj` `parse.cj` `memory.cj` `operations.cj` `print.cj` `numparse.cj` | 类型树/解析/打印/构建/增删改/比较/内存 |
| `cJSON_Utils.c` + `cJSON_Utils.h` | 1569 | `src/pointer.cj` `patch.cj` | JSON Pointer/Path/Patch/MergePatch/Sort |
| `fuzzing/*.c` | 307 | `src/fuzz.cj` | AFL/libFuzzer 读入入口 |
| `test.c` | — | `src/demo.cj` | 端到端功能验证 |

## 构建
```bash
cjc-run.py build c/cjson4cj 1.0.0
```

## 平台说明
- `package cjson4cj` 统一包名，所有 .cj 文件平铺在 `src/` 下
- 上游 C 语言指针链表 → Cangjie class + 引用，保留双向链表语义
- 解析器手写递归下降 (Cangjie 1.0.5 无正则/解析器生成器)
- 数字解析手动实现避开标准库遮蔽问题
