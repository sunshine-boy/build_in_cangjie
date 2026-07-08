// colorama4cj-initialise: 初始化模块
// 上游对应: colorama/initialise.py
// 移植说明: 上游 init() 替换 sys.stdout/sys.stderr 为 AnsiToWin32 代理; 仓颉 1.0.5 无 sys 流绑定 API, 提供状态机与 AnsiToWin32 实例管理

package colorama4cj_initialise
import colorama4cj_ansi.*
import colorama4cj_ansitowin32.*

// 已包装的流字典 (对应上游 wrapped_stdout/wrapped_stderr)
// 仓颉版用全局可变变量记录是否已 init
public var initialized: Bool = false

// 当前包装器实例 (对应上游 Ansitowin32 实例)
public var currentWrapper: Option<AnsiToWin32> = None<AnsiToWin32>

// 初始化 (对应上游 init())
// init 是仓颉关键字, 改名 initConsole
// wrap!: 是否包装 sys 流 (仓颉版无 sys 流, 仅构造 AnsiToWin32 实例)
// autoreset!: 每次 write 后自动重置颜色
// strip!: 剥离 ANSI 序列
// convert!: 转换 ANSI 序列为 Win32 调用 (非 Windows 平台无效)
public func initConsole(wrap!: Bool = true, autoreset!: Bool = false,
                 strip!: Option<Bool> = None, convert!: Option<Bool> = None): Unit {
    if (initialized && !(wrap && autoreset)) { return }
    let w = AnsiToWin32("stdout", convert: convert, strip: strip, autoreset: autoreset)
    currentWrapper = Some<AnsiToWin32>(w)
    initialized = true
}

// 反初始化 (对应上游 deinit())
public func deinit(): Unit {
    initialized = false
    currentWrapper = None<AnsiToWin32>
}

// 重新初始化 (对应上游 reinit())
public func reinit(autoreset!: Bool = false,
                   strip!: Option<Bool> = None, convert!: Option<Bool> = None): Unit {
    deinit()
    initConsole(wrap: true, autoreset: autoreset, strip: strip, convert: convert)
}

// 仅修复 Windows 控制台 (对应上游 just_fix_windows_console())
// 非 Windows 平台为 no-op (与上游行为一致)
public func justFixWindowsConsole(): Unit {
    // 非 Windows 平台无需修复 (上游判断 os.name == 'nt' 否则 return)
    return
}

// 在指定输出中渲染带 ANSI 的文本 (对应上游 colorama_text())
public func coloramaText(strip!: Option<Bool> = None, convert!: Option<Bool> = None): Unit {
    // 上游返回流代理; 仓颉版暂返回 Unit (无 sys 流绑定)
    return
}
