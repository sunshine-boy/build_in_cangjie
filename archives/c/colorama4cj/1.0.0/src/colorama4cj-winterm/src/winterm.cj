// colorama4cj-winterm: Windows 终端模块 (非 Windows 平台 stub)
// 上游对应: colorama/winterm.py
// 移植说明: 上游 winterm.py 通过 Win32 API 设置 console 颜色/光标; 非 Windows 平台为 stub

package colorama4cj_winterm
import colorama4cj_win32.*

// Windows 颜色枚举 (对应上游 WinColor)
public enum WinColor {
    | Black
    | Red
    | Green
    | Yellow
    | Blue
    | Magenta
    | Cyan
    | Grey   // 上游 WHITE 映射为 GREY

    public func code(): Int64 {
        match (this) {
            case Black   => 0
            case Red     => 4
            case Green   => 2
            case Yellow  => 14
            case Blue    => 1
            case Magenta => 5
            case Cyan    => 3
            case Grey    => 7
        }
    }
}

// Windows 样式枚举 (对应上游 WinStyle)
public enum WinStyle {
    | Normal
    | Bright

    public func code(): Int64 {
        match (this) {
            case Normal => 0
            case Bright => 8   // FOREGROUND_INTENSITY
        }
    }
}

// 启用 VT 处理 (对应上游 enable_vt_processing)
// 非 Windows 平台直接返回 true (Unix 系原生支持 ANSI)
public func enableVtProcessing(fd: Int64): Bool {
    return true   // 非 Windows stub
}

// Windows 终端代理类 (对应上游 WinTerm)
// 非 Windows 平台所有方法为 no-op
public class WinTerm {
    public init() {}

    // 设置前景色 (上游 fore)
    public func fore(color: WinColor, intensity!: Bool = false, onStderr!: Bool = false): Unit {}
    // 设置背景色 (上游 back)
    public func back(color: WinColor, onStderr!: Bool = false): Unit {}
    // 设置样式 (上游 style)
    public func style(style: WinStyle, onStderr!: Bool = false): Unit {}
    // 重置所有 (上游 reset_all)
    public func resetAll(onStderr!: Bool = false): Unit {}
    // 擦除屏幕 (上游 erase_screen)
    public func eraseScreen(mode!: Int64 = 0, onStderr!: Bool = false): Unit {}
    // 擦除行 (上游 erase_line)
    public func eraseLine(mode!: Int64 = 0, onStderr!: Bool = false): Unit {}
    // 设置光标位置 (上游 set_cursor_position)
    public func setCursorPosition(x: Int64, y: Int64, onStderr!: Bool = false): Unit {}
    // 光标偏移 (上游 cursor_adjust)
    public func cursorAdjust(x: Int64, y: Int64, onStderr!: Bool = false): Unit {}
    // 设置标题 (上游 set_title)
    public func setTitle(title: String): Unit {}
}

// 全局 winterm 实例 (对应上游 ansitowin32.py 中的 winterm 全局变量)
// 非 Windows 平台保持 None
public func wintermInstance(): Option<WinTerm> {
    if (windll().isSome()) {
        return Some(WinTerm())
    }
    return None
}
