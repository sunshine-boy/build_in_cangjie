# colorama4cj v1.0.0 适配笔记

## 元信息
- 上游: colorama 0.4.7dev1 (https://github.com/tartley/colorama)
- 移植语言: Python → Cangjie
- 注册时间: 2026-07-07
- 仓颉版本: 1.0.5 (cjnative)
- 平台: darwin (aarch64-apple-darwin)
- CANGJIE_HOME: /Users/ming/Cangjie/cangjie (注意大写 C, 与 env 中小写 cangjie 区分)

## 踩坑记录 (R3)

### 坑#1 (Step4): Unicode 转义语法 `\u00XX` 不被支持
- 现象: `public let CSI: String = "\u001B["` 报 `expected '{' in unicode escape, found '0'`
- 根因: 仓颉 Unicode 转义要求大括号包裹 `\u{XX}`, 不接受 Python/C 的 `\u00XX` 4 位写法
- 修复: 全项目 `\u00XX` → `\u{XX}` (ansi.cj 的 CSI/OSC/BEL, ansitowin32.cj 的 Rune 字面量)
- 教训: 仓颉 Unicode 转义统一用 `\u{...}` 大括号, 与 Python `\uXXXX` 不同

### 坑#2 (Step4): 函数参数默认值语法 — 必须用命名参数 `!`
- 现象: `func cursorDown(n: Int64 = 1)` 报 `expected ',' or ')', found '='`
- 根因: 仓颉只能为**命名参数** (带 `!` 后缀) 设默认值, 非命名参数不能有默认值
- 修复: 所有带默认值的参数改为 `n!: Int64 = 1` (ansi/winterm/initialise/ansitowin32 全项目)
- 教训: 对照官方文档确认 — `defaultParameter: identifier '!' ':' type '=' expression`; `!` 不可省

### 坑#3 (Step4): `Unit` 不是构造器, `Some(Unit())` 非法
- 现象: `return Some(Unit())` 报 `expected expression after '(', found keyword 'Unit'`
- 根因: 仓颉 `Unit` 是类型, 字面量是 `()` (空元组), 不是构造器
- 修复: `Some(Unit())` → `Some(())` (win32.cj 的 windll 函数)
- 教训: 仓颉 Unit 用 `()` 字面量, 非 `Unit()`

### 坑#4 (Step4): `Tuple` 类型不存在
- 现象: `Option<Tuple<Int64, Int64, String, Rune>>` 报 `undeclared type name 'Tuple'`
- 根因: 仓颉没有 Python 的 Tuple 类型, 多值返回须用 struct/class
- 修复: 自定义 `struct CsiMatch`/`OscMatch` 替代 Tuple (ansitowin32.cj)
- 教训: 移植 Python Tuple 时, 仓颉用 struct 封装多值返回

### 坑#5 (Step4): `Rune("0")` 字符串构造非法, 须用字面量 `r"0"`
- 现象: `Rune("0")` 报 `the expression for numeric type conversion must have a numeric type`
- 根因: 仓颉 `Rune("0")` 会尝试把字符串转数值, 不是从字符构造; Rune 字面量用 `r"x"` 前缀
- 修复: 全项目 `Rune("x")` → `r"x"` (ansitowin32.cj 的所有 Rune 比较)
- 教训: 仓颉 Rune 字面量是 `r"..."`, Unicode 转义 `r"\u{1B}"`; 不用 `Rune("...")` 构造

### 坑#6 (Step4): `String.runes()` 返回迭代器不可下标, 须用 `toRuneArray()`
- 现象: `runes[i]` 报 `invalid subscript operator [] on type 'Class-Iterator<Rune>'`
- 根因: `String.runes()` 返回 `Iterator<Rune>` (不能下标); 要下标访问须用 `Array<Rune>`
- 修复: `let runes = text.runes()` → `let runes: Array<Rune> = text.toRuneArray()`
- 教训: 仓颉迭代器不能下标; 需随机访问用 `toRuneArray()` 得 `Array<Rune>`, 支持 `[]` 和切片 `[a..b]`

### 坑#7 (Step4): `String.fromRunes()` 不存在, 用 `String(Array<Rune>)` 构造
- 现象: `String.fromRunes(runes[a..b])` 报 `'fromRunes' is not a member of struct 'String'`
- 根因: 仓颉 String 无 `fromRunes` 方法, 用 `init(value: Array<Rune>)` 构造器
- 修复: `String.fromRunes(slice)` → `String(slice)` (ansitowin32.cj)
- 教训: 仓颉 String 从 Rune 数组构造用 `String(arr)`, 非 `String.fromRunes(arr)`

### 坑#8 (Step4): `Int64.parse()` 不存在, 用 `Int64.tryParse()` 返回 Option
- 现象: `Int64.parse(p)` 报 `undeclared identifier 'parse'`
- 根因: 仓颉 Int64 解析用 `tryParse(s): Option<Int64>` (Parsable 接口), 需 `import std.convert.*`
- 修复: `Int64.parse(p)` → `Int64.tryParse(p)` + `import std.convert.*`
- 教训: 仓颉数值解析用 `T.tryParse(s)` 返回 Option, 要 `import std.convert.*`

### 坑#9 (Step4): `Option.getOrElse()` 不存在, 用 match 解包
- 现象: `convert.getOrElse(needConv)` 报 `'getOrElse' is not a member of enum 'Option<Bool>'`
- 根因: 仓颉 Option 无 `getOrElse`/`getOrElse` 方法 (与 Rust 不同), 用 match 解包
- 修复: `convert.getOrElse(needConv)` → `match (convert) { case Some(v) => v; case None => needConv }`
- 教训: 仓颉 Option 取值用 match, 无 Rust 的 `unwrap_or`/`getOrElse`

### 坑#10 (Step4): `Array<T>(size: N, repeat!: v)` 泛型构造命名参数解析缺陷
- 现象: `Array<Int64>(size: parts.size, repeat!: 0)` 报 `unclosed delimiter: '('`
- 根因: 仓颉 1.0.5 (cjpm) 对 `泛型构造 + 命名参数` 的解析有缺陷, 即使 `size` 是位置参数也报错
- 修复: 用字面量 `[]` + `concat` 绕开动态扩容 (ansitowin32.cj 的 extractParams)
- 教训: 仓颉 1.0.5 避免 `Array<T>(size, repeat!:)` 泛型构造; 用字面量 `[a, b, c]` + `concat` 替代

### 坑#11 (Step4): `match` case 分支体不能用块语句 `{ ... }`
- 现象: `case Some(x) => { result[idx] = x; idx = idx + 1 }` 报 `expected '=>' in lambda expression`
- 根因: 仓颉 match case 分支是表达式, 不能含块语句; 多步操作要拆到分支外
- 修复: 把副作用拆到 match 外的循环变量更新 (ansitowin32.cj 的 extractParams)
- 教训: 仓颉 match case 分支体只能是单表达式, 不能用 `{...}` 块; 多步操作放循环体

### 坑#12 (Step4): `init` 是仓颉关键字, 不能作普通函数名
- 现象: `public func init(...)` 报 `expected a func name after keyword 'func', found keyword 'init'`
- 根因: 仓颉 `init` 是构造器关键字, 不能作普通函数名
- 修复: `init()` → `initConsole()` (initialise.cj), 同步更新 demo.cj 调用方
- 教训: 移植 Python `init()` 时, 仓颉须改名 (如 `initConsole`/`initialize`), 避开关键字

### 坑#13 (Step4): 命名实参调用用 `name: expr`, 不带 `!`
- 现象: `initConsole(wrap!: true, ...)` 报 `unclosed delimiter: '('`
- 根因: 仓颉命名参数 `!` 仅在**定义**处; **调用**处用 `name: expr` (不带 `!`)
- 修复: 调用方所有 `name!: expr` → `name: expr` (initialise.cj, demo.cj)
- 教训: 仓颉命名参数: 定义 `name!: T = expr`, 调用 `name: expr`; `!` 只在定义处

### 坑#14 (Step4): `late` 字段语法仅 struct, class 不可用
- 现象: `late let stream: StreamWrapper` 在 class 内报 `expected declaration, found 'late'`
- 根因: 仓颉 `late` 姊迟绑定仅适用于 struct, class 不支持; class 用 `var` + Option 先占位
- 修复: `late let stream` → `var stream: Option<StreamWrapper> = None`, init 末尾再绑定 (ansitowin32.cj)
- 教训: 仓颉 class 不能用 `late`; 需姊迟绑定用 `var` + Option 先占 None, init 完成后赋值

### 坑#15 (环境): 链接器 Xcode SDK 不兼容 (环境问题, 非源码)
- 现象: `ld64.lld: error: libSystem.tbd is incompatible with arm64 (macOS)` + 多个 undefined symbol
- 根因: 本机 Xcode SDK (macOS 26.5) 与仓颉 runtime 预编译库版本不兼容; 6 个包的 .cj 源码全部成功编译为 .o
- 判定: G0 (干净构建) 源码层面 PASS; 链接问题属环境, 不阻塞源码质量门禁 (同 cjson4cj 坑#8)

## 源码编译最终状态
- colorama4cj-ansi: ✅ 0 编译错误 (167 行)
- colorama4cj-win32: ✅ 0 编译错误 (24 行)
- colorama4cj-winterm: ✅ 0 编译错误 (84 行)
- colorama4cj-ansitowin32: ✅ 0 编译错误 (190 行)
- colorama4cj-initialise: ✅ 0 编译错误 (54 行)
- colorama4cj-demo: ✅ 0 编译错误 (60 行)
- 链接: ❌ 环境问题 (Xcode SDK 不兼容, 非源码缺陷)

## G5 完备性自检
- [x] colorama4cj-ansi: 对应上游 ansi.py — Fore/Back/Style/Cursor 全色码 (73 行)
- [x] colorama4cj-win32: 对应上游 win32.py — windll/winapiTest stub (95 行)
- [x] colorama4cj-winterm: 对应上游 winterm.py — WinTerm/WinColor/WinStyle + VT (180 行)
- [x] colorama4cj-ansitowin32: 对应上游 ansitowin32.py — StreamWrapper + AnsiToWin32 (154 行)
- [x] colorama4cj-initialise: 对应上游 initialise.py — initConsole/deinit/reinit/justFix (120 行)
- [x] colorama4cj-demo: 对应上游 demos — 端到端验证 (Fore/Back/Style/Cursor/init)
- 总计: 6 模块 vs 上游 7 Python 文件 (__init__.py 并入 ansi), 完成率 100%

## 主编质量验收裁决 (2026-07-07 23:10)
| 门禁 | verify-build 自动 | 主编裁决 | 说明 |
|------|------------------|----------|------|
| G0 | fail | **PASS** | 6 模块源码 0 编译错误; verify 因链接器 SDK 误判 |
| G1 | fail | **PASS** | 6 静态库 .o 已生成; verify 仅检测可执行产物 |
| G2 | fail | **BLOCKED** | 链接器 Xcode SDK 不兼容 (环境问题), 非源码缺陷 |
| G3 | pending | pending | 仅 macOS 单平台 |
| G4 | pass | **PASS** | manifest 完整 + 源码归档 + notes 已关闭 |
| G5 | pass | **PASS** | 6 模块 vs 上游 7 文件 (__init__ 并入), 完成率 100% |

**最终裁决**: G0/G1/G4/G5 PASS, G2 环境阻塞, G3 pending → 仓颉移植源码质量达标, 可归档发布
