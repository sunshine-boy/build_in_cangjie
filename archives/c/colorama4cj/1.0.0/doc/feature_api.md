# colorama4cj 接口说明

主要是核心类和成员函数说明。统一 `package colorama4cj`, 引用方式 `import colorama4cj.*`

## ANSI 转义码生成 (ansi.cj)

### 控制序列常量
- `CSI: String` — 控制序列引入符 `ESC [`
- `OSC: String` — 操作系统命令 `ESC ]`
- `BEL: String` — 响铃声 `0x07`

### 工具函数
- `codeToChars(code: Int64): String` — 数字码转 ANSI 字符序列
- `setTitle(title: String): String` — 设置终端标题
- `clearScreen(mode!: Int64 = 2): String` — 清屏
- `clearLine(mode!: Int64 = 2): String` — 清行
- `cursorUp(n!: Int64 = 1): String` — 光标上移
- `cursorDown(n!: Int64 = 1): String` — 光标下移
- `cursorForward(n!: Int64 = 1): String` — 光标前移
- `cursorBack(n!: Int64 = 1): String` — 光标后移
- `cursorPos(x!: Int64 = 1, y!: Int64 = 1): String` — 设置光标位置

### 颜色枚举
- `enum ForeColor` — 前景色 (Black/Red/Green/.../Reset/Light*Ex)
  - `func code(): Int64` — 取数值码
  - `func chars(): String` — 取 ANSI 转义字符串
- `enum BackColor` — 背景色 (同 ForeColor 结构)
- `enum StyleCode` — 样式 (Bright/Dim/Normal/ResetAll)

### 便捷构造
- `Fore(color: ForeColor): String` — 前景色便捷构造
- `Back(color: BackColor): String` — 背景色便捷构造
- `Style(style: StyleCode): String` — 样式便捷构造

## AnsiToWin32 转换器 (ansitowin32.cj)

### struct CsiMatch
CSI 匹配结果: `start`/`end`/`paramString`/`command`

### struct OscMatch
OSC 匹配结果: `start`/`end`/`paramString`

### class AnsiParser
- `func matchCsi(text: String, off: Int64): Option<CsiMatch>` — 匹配 CSI 序列
- `func matchOsc(text: String, off: Int64): Option<OscMatch>` — 匹配 OSC 序列

### class StreamWrapper
- `func write(text: String): Unit` — 写入文本
- `func flush(): Unit` — 刷新
- `func isatty(): Bool` — 是否 tty
- `func closed(): Bool` — 是否已关闭

### class AnsiToWin32
- `init(wrappedName: String, convert!: Option<Bool> = None, strip!: Option<Bool> = None, autoreset!: Bool = false)`
- `func shouldWrap(): Bool` — 是否需要包装
- `func write(text: String): Unit` — 写入文本
- `func resetAll(): Unit` — 重置所有
- `func writeAndConvert(text: String): Unit` — 写入并转换

### 工具函数
- `extractParams(command: Rune, paramString: String): Array<Int64>` — 提取 CSI 参数数字列表

## 初始化 (initialise.cj)

- `var initialized: Bool` — 是否已 init
- `var currentWrapper: Option<AnsiToWin32>` — 当前包装器实例
- `func initConsole(wrap!: Bool = true, autoreset!: Bool = false, strip!: Option<Bool> = None, convert!: Option<Bool> = None): Unit` — 初始化
- `func deinit(): Unit` — 反初始化
- `func reinit(autoreset!: Bool = false, strip!: Option<Bool> = None, convert!: Option<Bool> = None): Unit` — 重新初始化
- `func justFixWindowsConsole(): Unit` — 仅修复 Windows 控制台 (非 Windows no-op)
- `func coloramaText(strip!: Option<Bool> = None, convert!: Option<Bool> = None): Unit` — 渲染带 ANSI 的文本

## Win32 API (win32.cj)

- `func isWindows(): Bool` — 平台探测
- `func windll(): Option<Unit>` — Windows 共享库绑定句柄 (非 Windows 为 None)
- `func winapiTest(): Bool` — 测试 WinAPI 是否可用

## Windows 终端 (winterm.cj)

### enum WinColor
Windows 颜色 (Black/Red/Green/.../Grey), `func code(): Int64`

### enum WinStyle
Windows 样式 (Normal/Bright), `func code(): Int64`

- `func enableVtProcessing(fd: Int64): Bool` — 启用 VT 处理

### class WinTerm
- `func fore(color: WinColor, intensity!: Bool = false, onStderr!: Bool = false): Unit`
- `func back(color: WinColor, onStderr!: Bool = false): Unit`
- `func style(style: WinStyle, onStderr!: Bool = false): Unit`
- `func resetAll(onStderr!: Bool = false): Unit`
- `func eraseScreen(mode!: Int64 = 0, onStderr!: Bool = false): Unit`
- `func eraseLine(mode!: Int64 = 0, onStderr!: Bool = false): Unit`
- `func setCursorPosition(x: Int64, y: Int64, onStderr!: Bool = false): Unit`
- `func cursorAdjust(x: Int64, y: Int64, onStderr!: Bool = false): Unit`
- `func setTitle(title: String): Unit`

- `func wintermInstance(): Option<WinTerm>` — 全局 winterm 实例
