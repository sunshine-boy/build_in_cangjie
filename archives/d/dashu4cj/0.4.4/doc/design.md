# dashu4cj 设计文档

## 上游
- 仓库: https://github.com/cmpute/dashu
- 版本: v0.4.4
- 许可证: MIT OR Apache-2.0

## 模块映射

| 上游 crate | 仓颉文件 | 行数 | 说明 |
|-----------|---------|------|------|
| dashu-base | `src/base.cj` | 96 | 通用 type/enum/interface + 进制转换工具 |
| dashu-int | `src/int.cj` | 342 | UBig (无符号) + IBig (有符号) 大整数 |
| dashu-float | `src/float.cj` | 117 | FBig 任意精度浮点数 |
| dashu-ratio | `src/ratio.cj` | 79 | RBig 任意精度有理数 |
| dashu-macros | `src/macros.cj` | 32 | ubig()/ibig()/i64() 便捷构造 |
| 验证 | `src/demo.cj` | 136 | 30+ 端到端测试断言 |

## 架构

```
.
├── doc/            设计文档与 API 说明
├── src/            仓颉源码 (平铺, 统一 package dashu4cj)
│   ├── base.cj       基础类型与工具
│   ├── int.cj        UBig + IBig 大整数
│   ├── float.cj      FBig 浮点数
│   ├── ratio.cj      RBig 有理数
│   ├── macros.cj     便捷构造宏
│   └── demo.cj       端到端验证
└── cjpm.toml        仓颉包管理清单
```
