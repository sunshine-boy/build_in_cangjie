/**
 * cj-runner/src/utils.cj
 * 通用工具函数 — 替代 Python utils.py
 */

import std.convert.*
import std.fs.*
import std.io.*
import std.json.*
import std.process.*
import std.subprocess.*
import std.time.*
import std.time.Instant

/**
 * 执行 Shell 命令并返回结果
 */
func run_cmd(cmd: String, cwd: String = ".", timeout_sec: Int64 = 0): ExecResult {
    try {
        var proc = CommandBuilder(cmd)
            .cwd(Path(cwd))
            .redirectStdout(Redirect.PIPE)
            .redirectStderr(Redirect.PIPE)
            .spawn()
        
        if timeout_sec > 0 {
            // 等待进程完成（带超时）
            if !proc.waitTimeout(Duration.fromSeconds(timeout_sec)) {
                proc.kill(Signal.TERM)
                return ExecResult(false, -1, "命令超时: ${cmd}", "命令执行超时 ${timeout_sec}s")
            }
        } else {
            proc.wait()
        }
        
        let stdout = proc.stdout().readToString()
        let stderr = proc.stderr().readToString()
        return ExecResult(
            proc.exitCode() == 0,
            proc.exitCode(),
            stdout.strip(),
            stderr.strip()
        )
    } catch (e: Exception) {
        return ExecResult(false, -1, "", "执行异常: ${e.message}")
    }
}

/**
 * 检查工具是否可用
 */
func check_tool(tool_name: String): Bool {
    let result = run_cmd("which ${tool_name} 2>/dev/null || where ${tool_name} 2>/dev/null")
    return result.success && result.stdout.size > 0
}

/**
 * 获取当前时间戳字符串
 */
func timestamp(): String {
    let now = Instant.now()
    let fmt = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
    return fmt.format(now)
}

/**
 * 获取今日日期字符串
 */
func today(): String {
    let now = Instant.now()
    let fmt = DateTimeFormatter.ofPattern("yyyy-MM-dd")
    return fmt.format(now)
}

/**
 * 格式化步骤输出
 */
func format_step(step_name: String): String {
    return "\n${"—".repeat(60)}\n  [${step_name}]\n${"—".repeat(60)}"
}

/**
 * 带级别的状态输出
 */
func print_status(msg: String, level: String = "INFO") {
    let prefix = HashMap<String, String>()
    prefix["INFO"]  = "  ℹ "
    prefix["OK"]    = "  ✅"
    prefix["WARN"]  = "  ⚠ "
    prefix["ERROR"] = "  ❌"
    prefix["STEP"]  = "  ▶ "
    
    let p = prefix.getOrElse(level, "  · ")
    println("${p} ${msg}")
}

/**
 * 输出 HANDOFF 中断块
 */
func print_handoff(project: String, version: String, step: Int64,
                    error: String, deps: Array<String> = []) {
    println("\n${"=".repeat(60)}")
    println("  HANDOFF — 构建中断")
    println("${"=".repeat(60)}")
    println("  PROJECT:        ${project}")
    println("  VERSION:        ${version}")
    println("  CURRENT_STEP:   Step${step}")
    println("  EXIT_REASON:    ${error}")
    if deps.size > 0 {
        println("  MISSING_DEPS:   ${deps.joinToString(", ")}")
    }
    println("  RESUME_CMD:     cj-runner build ${project} --resume-from=Step${step}")
    println("  TIMESTAMP:      ${timestamp()}")
    println("${"=".repeat(60)}\n")
}

/**
 * 读取文本文件内容
 */
func read_text(path: String): String {
    let file = File(path, OpenMode.READ)
    let content = file.reader().readToString()
    file.close()
    return content
}

/**
 * 写入文本文件
 */
func write_text(path: String, content: String) {
    let parent = Path(path).parent
    if parent != nil && !parent!.exists() {
        parent!.createDirectories()
    }
    let file = File(path, OpenMode.CREATE_WRITE_TRUNC)
    file.writer().write(content)
    file.close()
}

/**
 * 检查路径是否存在
 */
func path_exists(path: String): Bool {
    return Path(path).exists()
}

/**
 * 检查是否是目录
 */
func is_dir(path: String): Bool {
    let p = Path(path)
    return p.exists() && p.isDirectory()
}

/**
 * 列出目录内容（仅子目录）
 */
func list_subdirs(path: String): Array<String> {
    let p = Path(path)
    if !p.exists() || !p.isDirectory() {
        return []
    }
    let entries: Array<String> = []
    for entry in p.iterate() {
        if entry.isDirectory() && !entry.name.startsWith(".") {
            entries.append(entry.name)
        }
    }
    return entries
}

/**
 * 创建目录（递归）
 */
func ensure_dir(path: String) {
    Path(path).createDirectories()
}
