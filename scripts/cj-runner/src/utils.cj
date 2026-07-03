/**
 * cj-runner/src/utils.cj
 * 通用工具函数 — 替代 Python utils.py
 */

package cjRunner

import std.collection.ArrayList
import std.convert.*
import std.fs.*
import std.io.*
import std.process.*
import std.time.*

/**
 * 执行 Shell 命令并返回结果
 */
func run_cmd(cmd: String, cwd: String, timeout_sec: Int64): ExecResult {
    try {
        let parts = cmd.split(" ")
        let command = parts[0]
        var arguments: Array<String> = []
        if (parts.size > 1) {
            arguments = parts[1..]
        }
        let proc = launch(command, arguments,
            workingDirectory: Some(Path(cwd)),
            stdOut: Pipe,
            stdErr: Pipe)
        
        let (exitCode, stdout, stderr) = proc.waitOutput()
        return ExecResult(
            exitCode == 0,
            exitCode,
            str_trim(String.fromUtf8(stdout)),
            str_trim(String.fromUtf8(stderr))
        )
    } catch (e: Exception) {
        return ExecResult(false, -1, "", "执行异常: ${e.message}")
    }
}

func run_cmd_defaults(cmd: String): ExecResult {
    return run_cmd(cmd, ".", 0)
}

/**
 * 检查工具是否可用
 */
func check_tool(tool_name: String): Bool {
    let result = run_cmd_defaults("which ${tool_name} 2>/dev/null || where ${tool_name} 2>/dev/null")
    return result.success && result.stdout.size > 0
}

/**
 * 获取当前时间戳字符串
 */
func timestamp(): String {
    let result = run_cmd_defaults("date +'%Y-%m-%d %H:%M:%S'")
    if (result.success) {
        return str_trim(result.stdout)
    }
    return "unknown-time"
}

/**
 * 获取今日日期字符串
 */
func today(): String {
    let result = run_cmd_defaults("date +'%Y-%m-%d'")
    if (result.success) {
        return str_trim(result.stdout)
    }
    return "unknown-date"
}

/**
 * 格式化步骤输出
 */
func format_step(step_name: String): String {
    return "\n${str_repeat("—", 60)}\n  [${step_name}]\n${str_repeat("—", 60)}"
}

/**
 * 带级别的状态输出
 */
func print_status(msg: String, level: String) {
    var prefix = ""
    if (level == "INFO") { prefix = "  ℹ " }
    else if (level == "OK") { prefix = "  ✅" }
    else if (level == "WARN") { prefix = "  ⚠ " }
    else if (level == "ERROR") { prefix = "  ❌" }
    else if (level == "STEP") { prefix = "  ▶ " }
    else { prefix = "  · " }
    println("${prefix} ${msg}")
}

func print_status_default(msg: String) {
    print_status(msg, "INFO")
}

/**
 * 输出 HANDOFF 中断块
 */
func print_handoff(project: String, version: String, step: Int64,
                    error: String, deps: Array<String>) {
    println("\n${str_repeat("=", 60)}")
    println("  HANDOFF — 构建中断")
    println("${str_repeat("=", 60)}")
    println("  PROJECT:        ${project}")
    println("  VERSION:        ${version}")
    println("  CURRENT_STEP:   Step${step}")
    println("  EXIT_REASON:    ${error}")
    if (deps.size > 0) {
        println("  MISSING_DEPS:   ${array_join(deps, ", ")}")
    }
    println("  RESUME_CMD:     cj-runner build ${project} --resume-from=Step${step}")
    println("  TIMESTAMP:      ${timestamp()}")
    println("${str_repeat("=", 60)}\n")
}

/**
 * 读取文本文件内容
 * 文件不存在时返回空字符串并输出警告，而非抛异常
 */
func read_text(path: String): String {
    if (!path_exists(path)) {
        print_status("文件不存在，返回空: ${path}", "WARN")
        return ""
    }
    try {
        let file = File(path, OpenMode.Read)
        let buffer = Array<Byte>(file.length, repeat: 0)
        file.read(buffer)
        file.close()
        unsafe {
            return String.fromUtf8(buffer)
        }
    } catch (e: Exception) {
        print_status("读取文件失败: ${path} — ${e.message}", "WARN")
        return ""
    }
}

/**
 * 写入文本文件
 */
func write_text(path: String, content: String) {
    let parent = Path(path).parent
    if (!parent.isEmpty() && !exists(parent.toString())) {
        Directory.create(parent.toString(), recursive: true)
    }
    let file = File(path, OpenMode.Write)
    unsafe { file.write(content.rawData()) }
    file.close()
}

/**
 * 检查路径是否存在
 */
func path_exists(path: String): Bool {
    return exists(Path(path))
}

/**
 * 检查是否是目录
 */
func is_dir(path: String): Bool {
    let p = Path(path)
    return exists(p) && FileInfo(p).isDirectory()
}

/**
 * 列出目录内容（仅子目录）
 */
func list_subdirs(path: String): Array<String> {
    let p = Path(path)
    if (!exists(p)) {
        return []
    }
    let fileInfos = Directory.readFrom(p)
    let entries = ArrayList<String>()
    for (info in fileInfos) {
        if (info.isDirectory() && !info.name.startsWith(".")) {
            entries.add(info.name)
        }
    }
    return entries.toArray()
}

/**
 * 创建目录（递归）
 */
func ensure_dir(path: String) {
    if (!exists(path)) {
        Directory.create(path, recursive: true)
    }
}

/**
 * 重复字符串 n 次（替代 String.repeat()）
 */
func str_repeat(s: String, n: Int64): String {
    let sb = StringBuilder()
    for (_ in 0..n) {
        sb.append(s)
    }
    return sb.toString()
}

/**
 * 连接字符串数组（替代 Array.joinToString()）
 */
func array_join(arr: Array<String>, sep: String): String {
    if (arr.size == 0) {
        return ""
    }
    let sb = StringBuilder()
    sb.append(arr[0])
    for (i in 1..arr.size) {
        sb.append(sep)
        sb.append(arr[i])
    }
    return sb.toString()
}

/**
 * 去除字符串两端空白（替代 String.trim()）
 */
func str_trim(s: String): String {
    if (s.size == 0) {
        return s
    }
    var start: Int64 = 0
    var end: Int64 = s.size - 1
    // 跳过前导空白
    while (start <= end) {
        let c = s[start]
        if (c != b' ' && c != b'\t' && c != b'\n' && c != b'\r') {
            break
        }
        start++
    }
    // 跳过后置空白
    while (end >= start) {
        let c = s[end]
        if (c != b' ' && c != b'\t' && c != b'\n' && c != b'\r') {
            break
        }
        end--
    }
    if (start > end) {
        return ""
    }
    return s[start..end + 1]
}
