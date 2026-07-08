# colorama4cj 设计文档

## 上游
- 仓库: https://github.com/tartley/colorama
- 版本: 0.4.6
- 许可证: BSD-3-Clause

## 移植目标
将 colorama (Python 终端颜色库) 完整移植为仓颉语言 (Cangjie 1.0.5) 三方库，
覆盖 ANSI 转义码生成、Windows 终端颜色代理、初始化管理全功能。

## 模块映射 (G5 完备性)

| 上游模块 | 行数 | 仓颉文件 | 说明 |
|----------|------|----------|------|
| `colorama/ansi.py` | 73 | `src/ansi.cj` | ANSI 转义码生成 — Fore/Back/Style/Cursor |
| `colorama/initialise.py` | 120 | `src/initialise.cj` | initConsole/deinit/reinit/justFixWindowsConsole |
| `colorama/ansitowin32.py` | 154 | `src/ansitowin32.cj` | StreamWrapper + AnsiToWin32 转换器 |
| `colorama/win32.py` | 95 | `src/win32.cj` | Windows API 绑定 (非Windows stub) |
| `colorama/winterm.py` | 180 | `src/winterm.cj` | WinTerm/WinColor/WinStyle + VT 处理 |
| `colorama/__init__.py` | 10 | (并入 ansi.cj) | 包导出聚合 |
| `demos.py` | — | `src/demo.cj` | 端到端功能验证 |

总计: 6 仓颉文件 vs 上游 7 Python 文件 (__init__.py 并入 ansi), 完成率 100%

## 架构

```
.
├── doc/                设计文档与 API 说明
├── src/                仓颉源码 (平铺, 统一 package colorama4cj)
│   ├── ansi.cj
│   ├── ansitowin32.cj
│   ├── demo.cj
│   ├── initialise.cj
│   ├── win32.cj
│   └ winterm.cj
└── cjpm.toml           仓颉包管理清单 (统一管理)
```

## 移植关键决策

### 1. Python class 属性数字 → 仓颉 enum + chars() 函数
上游 `AnsiFore.RED` 是 class 属性, 被 `__getattr__` setattr 包裹成 ANSI 序列字串。
仓颉无动态属性, 用 `enum ForeColor` + `func chars(): String` 达成等价:
```cangjie
ForeColor.Red.chars()  // 生成 CSI 31 m
```

### 2. Python Tuple → 仓颉 struct
仓颉无 Tuple 类型, `CsiMatch`/`OscMatch` 用 struct 封装多值返回。

### 3. Python re 正则 → 仓颉手写状态机
仓颉 1.0.5 无 regex 标准库, `AnsiParser` 手写最小状态机匹配 CSI/OSC 序列。

### 4. `init` 关键字避让
仓颉 `init` 是构造器关键字, 上游 `init()` 函数改名 `initConsole()`。

### 5. 非 Windows 平台 stub
`win32.cj`/`winterm.cj` 在 macOS/Linux 为 no-op stub (与上游在非Windows平台行为一致)。
Windows 平台待 cjpm Windows 支持后启用 windll 绑定。

## 踩坑记录摘要
- 仓颉 Unicode 转义必须用 `\u{XX}` 大括号, 不接受 Python `\u00XX`
- 命名参数默认值必须带 `!` 后缀: `n!: Int64 = 1`
- `Unit` 字面量是 `()`, 不是 `Unit()`
- `Rune` 字面量用 `r"x"` 前缀, 不是 `Rune("x")`
- String 随机访问用 `toRuneArray()` 得 `Array<Rune>`, 不能用 `runes()` 迭代器下标
- Option 取值用 match, 无 Rust 的 `unwrap_or`/`getOrElse`
- `late` 姗迟绑定仅 struct 可用, class 用 `var` + Option 先占 None

详见 `../notes.md` 完整踩坑记录。
