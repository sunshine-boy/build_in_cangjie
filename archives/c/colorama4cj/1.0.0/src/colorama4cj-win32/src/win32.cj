// colorama4cj-win32: Win32 API 绑定模块 (非 Windows 平台 stub)
// 上游对应: colorama/win32.py
// 移植说明: 上游 win32.py 通过 ctypes 绑定 kernel32/current 共享库; 仓颉版在非 Windows 平台为 stub

package colorama4cj_win32

// 平台探测 (仓颉标准库 os 平台标识)
public func isWindows(): Bool {
    return false   // macOS/Linux stub; Windows 平台待 cjpm 支持后实现
}

// 上游 windll: Windows 共享库绑定句柄; 非 Windows 平台为 None
// 仓颉版用 Option<Unit> 表达缺失 (非 Windows 平台为 None, Windows 平台为 Some(()))
public func windll(): Option<Unit> {
    if (isWindows()) {
        return Some(())
    }
    return None
}

// 上游 winapi_test(): 测试 WinAPI 是否可用
public func winapiTest(): Bool {
    return false   // 非 Windows 平台永远返回 false, 与上游行为一致
}
