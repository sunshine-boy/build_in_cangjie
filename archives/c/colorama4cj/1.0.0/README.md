# colorama4cj

> colorama 0.4.7dev1 的仓颉语言（Cangjie）完整移植版

## 上游
- 仓库: https://github.com/tartley/colorama
- 版本: 0.4.7dev1
- 许可证: BSD-3-Clause

## 模块映射 (G5 完备性)

| 上游模块 | 行数 | 仓颉模块 | 说明 |
|----------|------|----------|------|
| `colorama/ansi.py` | 73 | `colorama4cj-ansi` | ANSI 转义码生成 — Fore/Back/Style/Cursor |
| `colorama/initialise.py` | 120 | `colorama4cj-initialise` | init/deinit/reinit/just_fix_windows_console |
| `colorama/ansitowin32.py` | 154 | `colorama4cj-ansitowin32` | StreamWrapper + AnsiToWin32 转换器 |
| `colorama/win32.py` | 95 | `colorama4cj-win32` | Windows API 绑定 (非Windows stub) |
| `colorama/winterm.py` | 180 | `colorama4cj-winterm` | WinTerm/WinColor/WinStyle + VT 处理 |
| `colorama/__init__.py` | 10 | `colorama4cj-core` (并入 ansi) | 包导出聚合 |
| `demos.py` | — | `colorama4cj-demo` | 端到端功能验证 |

## 构建
```bash
cjc-run.py build colorama4cj
```

## 平台说明
- macOS/Linux: Win32/winterm 模块为 stub (上游在非Windows平台也是 no-op)
- Windows: 待 cjpm Windows 支持后启用 windll 绑定
