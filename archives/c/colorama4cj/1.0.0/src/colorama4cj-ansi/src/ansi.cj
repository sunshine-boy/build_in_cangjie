// colorama4cj-ansi: ANSI 转义码生成模块
// 上游对应: colorama/ansi.py
// 移植说明: Python class 属性数字 → Cangjie enum + 函数生成 ANSI 转义字符串

package colorama4cj_ansi

// 控制序列引入符 CSI (ESC [)
public let CSI: String = "\u{1B}["
// 操作系统命令 OSC (ESC ])
public let OSC: String = "\u{1B}]"
// 响铃声 BEL (\a = 0x07)
public let BEL: String = "\u{07}"

// 将数字码转为 ANSI 字符序列 (CSI <code> m)
public func codeToChars(code: Int64): String {
    return CSI + code.toString() + "m"
}

// 设置终端标题 (OSC 2 ; <title> BEL)
public func setTitle(title: String): String {
    return OSC + "2;" + title + BEL
}

// 清屏 (CSI <mode> J), mode 默认 2 (整屏)
public func clearScreen(mode!: Int64 = 2): String {
    return CSI + mode.toString() + "J"
}

// 清行 (CSI <mode> K), mode 默认 2 (整行)
public func clearLine(mode!: Int64 = 2): String {
    return CSI + mode.toString() + "K"
}

// === 前景色码 (对应上游 AnsiFore 数值) ===
public enum ForeColor {
    | Black       // 30
    | Red         // 31
    | Green       // 32
    | Yellow      // 33
    | Blue        // 34
    | Magenta     // 35
    | Cyan        // 36
    | White       // 37
    | Reset       // 39
    | LightBlackEx    // 90
    | LightRedEx      // 91
    | LightGreenEx    // 92
    | LightYellowEx   // 93
    | LightBlueEx     // 94
    | LightMagentaEx  // 95
    | LightCyanEx     // 96
    | LightWhiteEx    // 97

    // 取数值码 (上游 AnsiFore 的 class attribute 数值)
    public func code(): Int64 {
        match (this) {
            case Black         => 30
            case Red           => 31
            case Green         => 32
            case Yellow        => 33
            case Blue          => 34
            case Magenta       => 35
            case Cyan          => 36
            case White         => 37
            case Reset         => 39
            case LightBlackEx    => 90
            case LightRedEx      => 91
            case LightGreenEx    => 92
            case LightYellowEx   => 93
            case LightBlueEx     => 94
            case LightMagentaEx  => 95
            case LightCyanEx     => 96
            case LightWhiteEx    => 97
        }
    }

    // 取 ANSI 转义字符串 (上游实例化后 setattr 的结果)
    public func chars(): String {
        return codeToChars(code())
    }
}

// === 背景色码 (对应上游 AnsiBack 数值) ===
public enum BackColor {
    | Black       // 40
    | Red         // 41
    | Green       // 42
    | Yellow      // 43
    | Blue        // 44
    | Magenta     // 45
    | Cyan        // 46
    | White       // 47
    | Reset       // 49
    | LightBlackEx    // 100
    | LightRedEx      // 101
    | LightGreenEx    // 102
    | LightYellowEx   // 103
    | LightBlueEx     // 104
    | LightMagentaEx  // 105
    | LightCyanEx     // 106
    | LightWhiteEx    // 107

    public func code(): Int64 {
        match (this) {
            case Black         => 40
            case Red           => 41
            case Green         => 42
            case Yellow        => 43
            case Blue          => 44
            case Magenta       => 45
            case Cyan          => 46
            case White         => 47
            case Reset         => 49
            case LightBlackEx    => 100
            case LightRedEx      => 101
            case LightGreenEx    => 102
            case LightYellowEx   => 103
            case LightBlueEx     => 104
            case LightMagentaEx  => 105
            case LightCyanEx     => 106
            case LightWhiteEx    => 107
        }
    }

    public func chars(): String {
        return codeToChars(code())
    }
}

// === 样式码 (对应上游 AnsiStyle 数值) ===
public enum StyleCode {
    | Bright     // 1
    | Dim        // 2
    | Normal     // 22
    | ResetAll   // 0

    public func code(): Int64 {
        match (this) {
            case Bright   => 1
            case Dim      => 2
            case Normal   => 22
            case ResetAll => 0
        }
    }

    public func chars(): String {
        return codeToChars(code())
    }
}

// === 光标控制 (对应上游 AnsiCursor) ===
public func cursorUp(n!: Int64 = 1): String    { return CSI + n.toString() + "A" }
public func cursorDown(n!: Int64 = 1): String  { return CSI + n.toString() + "B" }
public func cursorForward(n!: Int64 = 1): String { return CSI + n.toString() + "C" }
public func cursorBack(n!: Int64 = 1): String  { return CSI + n.toString() + "D" }
public func cursorPos(x!: Int64 = 1, y!: Int64 = 1): String {
    return CSI + y.toString() + ";" + x.toString() + "H"
}

// === Fore/Back/Style 契约: 提供与上游实例同名便捷字符串常量 ===
// 上游 Fore.RED 是实例属性 (被 setattr 包裹成 ANSI 序列)
// 仓颉版用 enum + chars() 函数达成等价: ForeColor.Red.chars()

// 前景色便捷构造 (对标上游 Fore.RED 等用法)
public func Fore(color: ForeColor): String { return color.chars() }
// 背景色便捷构造 (对标上游 Back.GREEN 等用法)
public func Back(color: BackColor): String { return color.chars() }
// 样式便捷构造 (对标上游 Style.BRIGHT 等用法)
public func Style(style: StyleCode): String { return style.chars() }
