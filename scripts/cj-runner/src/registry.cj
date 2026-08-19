/**
 * cj-runner/src/registry.cj
 * 项目注册与状态管理 — 替代 Python registry.py
 */

package cjRunner

import std.collection.ArrayList
import std.convert.*
import std.fs.*
import std.io.*
import std.process.*

/**
 * 初始化（注册）新项目
 *
 * 用法: cj-runner init <project_id> <version>
 */
func cmd_init(args: Array<String>) {
    if (args.size < 2) {
        println("用法: cj-runner init <project_id> <version>")
        println("示例: cj-runner init example/http-server 1.0.0")
        return
    }

    let project_id = args[0]
    let version = args[1]

    if (!_is_safe_token(project_id)) {
        print_status("非法 project_id (含 shell 元字符): ${project_id}", "ERROR")
        return
    }
    if (!_is_safe_token(version)) {
        print_status("非法 version (含 shell 元字符): ${version}", "ERROR")
        return
    }

    println(format_step("Step 1: 项目注册"))
    print_status("注册项目: ${project_id} v${version}", "STEP")

    // 解析项目路径 archives/{letter}/{name}/
    let project_path = "${ARCHIVES_DIR_REL}/" + project_id
    let version_path = project_path + "/" + version

    if (path_exists(version_path)) {
        print_status("版本目录已存在: ${version_path}", "WARN")
        // 简单确认（交互式跳过，非 TTY 模式默认覆盖）
        print_status("继续执行...", "INFO")
    }

    // 创建版本目录结构
    ensure_dir(version_path)
    ensure_dir(version_path + "/packaging")
    ensure_dir(version_path + "/reports")

    // 创建项目级 manifest
    let project_manifest_path = project_path + "/manifest.yaml"
    if (!path_exists(project_manifest_path)) {
        let yaml_lines: Array<String> = [
            "# Cangjie-TPC manifest",
            "# 自动生成 by cj-runner init",
            "build_status: registered",
            "cangjie_version: '1.0.5'",
            "created_at: '${today()}'",
            "description: ''",
            "id: ${project_id}",
            "license: MIT",
            "name: ${project_id.split("/")[project_id.split("/").size - 1]}",
            "platforms: [macos, linux, windows]",
            "repo_url: ''",
            "tags: []",
        ]
        let yaml_content = array_join(yaml_lines, "\n") + "\n"
        write_text(project_manifest_path, yaml_content)
        print_status("项目 manifest 已创建", "OK")
    } else {
        print_status("项目 manifest 已存在，跳过", "WARN")
    }

    // 创建版本级 manifest
    let ver_manifest_path = version_path + "/manifest.yaml"
    let ver_yaml_lines: Array<String> = [
        "# Cangjie-TPC version manifest",
        "version: '${version}'",
        "build_status: registered",
        "cangjie_version: '1.0.5'",
        "stdx_version: '0.1.0'",
        "dependencies: []",
        "quality_gates:",
        "  G0: pending",
        "  G1: pending",
        "  G2: pending",
        "  G3: pending",
        "  G4: pending",
    ]
    let ver_yaml = array_join(ver_yaml_lines, "\n") + "\n"
    write_text(ver_manifest_path, ver_yaml)

    // 创建 README
    let readme_path = version_path + "/README.md"
    if (!path_exists(readme_path)) {
        let readme_lines: Array<String> = [
            "# ${project_id} v${version}\n",
            "注册时间: ${timestamp()}\n",
            "## 构建命令\n",
            "```bash",
            "cj-runner build ${project_id} ${version}",
            "```\n",
        ]
        let readme = array_join(readme_lines, "\n")
        write_text(readme_path, readme)
    }

    // 创建适配笔记模板
    let notes_path = version_path + "/notes.md"
    if (!path_exists(notes_path)) {
        let notes_lines: Array<String> = [
            "# ${project_id} v${version} 适配笔记\n",
            "## 环境信息\n",
            "- 仓颉版本: ",
            "- 平台: ",
            "- stdx 版本: \n",
            "## 踩坑记录\n",
            "<!-- 编译过程中遇到的问题和解决方案 -->\n",
        ]
        let notes = array_join(notes_lines, "\n")
        write_text(notes_path, notes)
    }

    print_status("项目注册完成", "OK")
    println("  项目路径: ${project_path}")
    println("  版本路径: ${version_path}")
}

/**
 * 查看项目构建状态
 *
 * 用法: cj-runner status <project_id> [version]
 */
func cmd_status(args: Array<String>) {
    if (args.size < 1) {
        println("用法: cj-runner status <project_id> [version]")
        return
    }

    let project_id = args[0]
    var version = ""
    if (args.size > 1) {
        version = args[1]
    }
    let project_path = "${ARCHIVES_DIR_REL}/${project_id}"

    if (!path_exists(project_path)) {
        print_status("项目未注册: ${project_id}", "ERROR")
        return
    }

    // 列出所有版本
    var versions = list_subdirs(project_path)
    if (version != "") {
        let filtered = ArrayList<String>()
        for (v in versions) {
            if (v == version) {
                filtered.add(v)
            }
        }
        versions = filtered.toArray()
    }

    println(format_step("构建状态"))
    for (ver in versions) {
        let ver_yaml_path = "${project_path}/${ver}/manifest.yaml"
        if (path_exists(ver_yaml_path)) {
            let content = read_text(ver_yaml_path)
            let lines = content.split("\n")
            var build_status = "unknown"
            var g0 = "?"
            var g1 = "?"
    for (line in lines) {
                if (line.startsWith("build_status:")) {
                    build_status = str_trim(line.split(":")[1])
                }
                if (line.startsWith("  G0:")) {
                    g0 = str_trim(line.split(":")[1])
                }
                if (line.startsWith("  G1:")) {
                    g1 = str_trim(line.split(":")[1])
                }
            }
            let icon = match (build_status) {
                case "success" => "✅"
                case "partial" => "🟡"
                case "built" => "🔵"
                case "failed" => "❌"
                case "building" => "🔄"
                case _ => "⬚"
            }
            println("  ${icon} ${project_id} v${ver}")
            println("     状态: ${build_status} | G0:${g0} G1:${g1}")
        } else {
            println("  ⬚ ${project_id} v${ver} — 无 manifest")
        }
    }
}
