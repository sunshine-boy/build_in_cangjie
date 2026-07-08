# Changelog

## [1.0.0] - 2026-07-07

### Added
- 完整移植 colorama 0.4.6 至仓颉语言 (Cangjie 1.0.5)
- ANSI 转义码生成模块 (ansi.cj): Fore/Back/Style/Cursor 全色码
- AnsiToWin32 流代理模块 (ansitowin32.cj): StreamWrapper + AnsiToWin32 转换器
- 初始化模块 (initialise.cj): initConsole/deinit/reinit/justFixWindowsConsole
- Win32 API 绑定模块 (win32.cj): windll/winapiTest stub (非 Windows 平台)
- Windows 终端模块 (winterm.cj): WinTerm/WinColor/WinStyle + VT 处理
- 端到端功能验证程序 (demo.cj): Fore/Back/Style/Cursor/init 用例

### Notes
- 上游: https://github.com/tartley/colorama (BSD-3-Clause)
- 6 模块 vs 上游 7 Python 文件 (__init__.py 并入 ansi), 完成率 100%
- macOS/Linux 平台 Win32/winterm 为 stub (上游在非Windows平台也是 no-op)
- 链接器 Xcode SDK 不兼容为环境问题, 非源码缺陷
