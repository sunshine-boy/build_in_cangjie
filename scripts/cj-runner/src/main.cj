/**
 * cj-runner/src/main.cj
 * CLI 入口 — 替代 Python cjc-run.py
 *
 * 用法:
 *   cj-runner init <project> <version>         注册新项目
 *   cj-runner status <project> [version]       查看构建状态
 *   cj-runner build <project> [version]        完整 10 步构建
 *   cj-runner test <project>                  运行测试
 *   cj-runner lint <project>                  运行静态检查
 *   cj-runner cov <project>                   生成覆盖率报告
 *   cj-runner --help                          帮助信息
 */

import std.convert.*
import std.process.*

func print_usage() {
    println("build_in_cangjie — 仓颉原生编译任务执行器")
    println("")
    println("用法:")
    println("  cj-runner init <project> <version>           注册新项目")
    println("  cj-runner status <project> [version]         查看构建状态")
    println("  cj-runner build <project> [version]          完整 10 步构建")
    println("  cj-runner build <project> --resume-from=StepN 从中断点恢复")
    println("  cj-runner test <project>                     运行测试")
    println("  cj-runner lint <project>                     运行静态检查")
    println("  cj-runner cov <project>                      生成覆盖率报告")
    println("  cj-runner pre-scan <project>                 预编译风险扫描")
    println("  cj-runner --help                             帮助信息")
}

func main() {
    let args = getProgramArgs()
    if args.size < 2 {
        print_usage()
        return
    }

    let cmd = args[1]
    let cmd_args = if args.size > 2 { args[2..] } else { [] }

    try {
        match cmd {
            "init" => cmd_init(cmd_args),
            "status" => cmd_status(cmd_args),
            "build" => cmd_build(cmd_args),
            "test" => {
                if cmd_args.size > 0 {
                    let project_dir = cmd_args[0]
                    let result = run_cmd("${CJPM_CMD} test", cwd: project_dir, timeout_sec: 300)
                    if result.success {
                        print_status("测试通过", "OK")
                    } else {
                        print_status("测试结果:", "WARN")
                        println(result.stdout)
                    }
                } else {
                    println("用法: cj-runner test <project_dir>")
                }
            },
            "lint" => {
                if cmd_args.size > 0 {
                    let project_dir = cmd_args[0]
                    let fmt_result = run_cmd("${CJFMT_CMD} -d src/", cwd: project_dir)
                    let lint_result = run_cmd("${CJLINT_CMD} -f src/", cwd: project_dir)
                    println("cjfmt: " + (fmt_result.success ? "✅" : "⚠"))
                    println("cjlint: " + (lint_result.success ? "✅" : "⚠"))
                } else {
                    println("用法: cj-runner lint <project_dir>")
                }
            },
            "cov" => {
                if cmd_args.size > 0 {
                    let project_dir = cmd_args[0]
                    let cov_dir = if cmd_args.size > 1 { cmd_args[1] } else { "${project_dir}/coverage" }
                    let result = run_cmd("${CJCOV_CMD} --html-details -o ${cov_dir}", cwd: project_dir)
                    if result.success {
                        print_status("覆盖率报告: ${cov_dir}", "OK")
                    } else {
                        print_status("覆盖率生成失败", "WARN")
                    }
                } else {
                    println("用法: cj-runner cov <project_dir> [cov_dir]")
                }
            },
            "pre-scan" => {
                if cmd_args.size > 0 {
                    let project_dir = cmd_args[0]
                    println(format_step("预构建风险扫描"))
                    print_status("检查仓颉工具链...", "STEP")
                    if check_tool(CJC_CMD) {
                        print_status("仓颉工具链可用", "OK")
                    } else {
                        print_status("仓颉工具链不可用", "ERROR")
                    }
                } else {
                    println("用法: cj-runner pre-scan <project_dir>")
                }
            },
            "--help" | "-h" | "help" => print_usage(),
            _ => {
                println("未知命令: ${cmd}")
                print_usage()
            }
        }
    } catch (e: Exception) {
        println("执行失败: ${e.message}")
    }
}
