/**
 * cj-runner/src/package.cj
 * 打包增强 — 替代 Python package_builder.py (增强版)
 *
 * 职责:
 *  1. 平台/架构检测 (macOS/Linux/Windows/HarmonyOS + arm64/x86_64)
 *  2. 规范化包名: {name}-{version}-{platform}-{arch}.tar.gz
 *  3. 收集编译产物并归档 (tar.gz)
 *  4. SHA256 签名: 每个 .tar.gz 生成 .sha256
 *  5. CycloneDX v1.4 SBOM: 生成 .sbom.json
 */

package cjRunner

import std.collection.ArrayList
import std.convert.*
import std.fs.*
import std.io.*
import std.process.*

/**
 * 检测平台与架构 (等效 Python _detect_platform_arch)
 * 返回 Array<String>: [platform, arch]
 */
func detect_platform_arch(): Array<String> {
    var platform = "linux"
    var arch = "unknown"

    let os_result = run_cmd_defaults("uname -s")
    if (os_result.success) {
        let os_name = str_trim(os_result.stdout)
        if (os_name.contains("Darwin")) {
            platform = "macos"
        } else if (os_name.contains("MINGW") || os_name.contains("MSYS")) {
            platform = "windows"
        } else if (os_name.contains("Linux")) {
            // HarmonyOS 检测: /etc/harmonyos-release
            let hos_result = run_cmd_defaults("cat /etc/harmonyos-release 2>/dev/null")
            if (hos_result.success && hos_result.stdout.size > 0) {
                platform = "harmonyos"
            } else {
                platform = "linux"
            }
        }
    }

    let arch_result = run_cmd_defaults("uname -m")
    if (arch_result.success) {
        let machine = str_trim(arch_result.stdout)
        if (machine == "x86_64" || machine == "amd64") {
            arch = "x86_64"
        } else if (machine == "aarch64" || machine == "arm64") {
            arch = "aarch64"
        } else {
            arch = machine
        }
    }

    return [platform, arch]
}

/**
 * 生成规范化包名: {name}-{version}-{platform}-{arch}.tar.gz
 */
func generate_package_name(project_id: String, version: String,
                           platform: String, arch: String): String {
    let name = project_id.replace("/", "_")
    return "${name}-${version}-${platform}-${arch}.tar.gz"
}

/**
 * 计算文件的 SHA256 哈希 (十六进制小写)
 */
func sha256_file(filepath: String): String {
    // 优先 shasum -a 256 (macOS), 回退 sha256sum (Linux)
    let r1 = run_cmd_defaults("shasum -a 256 ${filepath} 2>/dev/null")
    if (r1.success && r1.stdout.size > 0) {
        return str_trim(r1.stdout.split(" ", 2)[0])
    }
    let r2 = run_cmd_defaults("sha256sum ${filepath} 2>/dev/null")
    if (r2.success && r2.stdout.size > 0) {
        return str_trim(r2.stdout.split(" ", 2)[0])
    }
    print_status("SHA256 计算失败: ${filepath}", "WARN")
    return ""
}

/**
 * 收集编译产物 (cf .cjpm.toml target-dir=build → build/release)
 * 返回: [产物绝对路径列表, 基准目录]
 */
func collect_artifacts(src_dir: String): Array<String> {
    let candidates = [
        "${src_dir}/build/release",
        "${src_dir}/target/release",
    ]
    for (d in candidates) {
        if (path_exists(d) && is_dir(d)) {
            let result = run_cmd("find ${d} -type f ! -name '*.o' ! -name '*.d' ! -name '*.tmp' ! -name '.cjpm-history' ! -name '.dep-cache' 2>/dev/null",
                                 ".", 15)
            if (result.success && result.stdout != "") {
                return [result.stdout, d]
            }
            return ["", d]
        }
    }
    return ["", ""]
}

/**
 * 执行打包: tar.gz 归档
 * 返回: 打包成功 or 产物为空 → true; 失败 → false
 */
func archive_artifacts(artifacts_txt: String, packaging_dir: String,
                       pkg_name: String, base_dir: String): Bool {
    ensure_dir(packaging_dir)
    let output_path = "${packaging_dir}/${pkg_name}"
    let removed_path = "${output_path}.tmp-rm"
    // 先删除可能存在的旧包
    run_cmd_defaults("rm -f ${removed_path}")

    if (base_dir == "") {
        print_status("未找到构建产物目录", "WARN")
        return false
    }

    // tar -czf 打包: 从 base_dir 相对路径归档, 排除中间产物
    let tar_result = run_cmd(
        "tar -czf ${output_path} -C ${base_dir} --exclude='*.o' --exclude='*.d' --exclude='*.tmp' .",
        ".", 60)
    if (tar_result.success) {
        print_status("打包完成: ${pkg_name}", "OK")
        return true
    } else {
        print_status("打包失败: ${tar_result.stderr}", "WARN")
        return false
    }
}

/**
 * 生成 CycloneDX v1.4 SBOM JSON (文字拼接, 不依赖 JSON 库)
 * dependencies: Array<String> 格式 "name@version"
 */
func generate_sbom(project_id: String, version: String, pkg_name: String,
                   sha256: String, platform: String, arch: String,
                   dependencies: Array<String>): String {
    let name = project_id.split("/")[project_id.split("/").size - 1]
    let ts_result = run_cmd_defaults("date -u +'%Y-%m-%dT%H:%M:%SZ'")
    var timestamp_val = "unknown"
    if (ts_result.success) {
        timestamp_val = str_trim(ts_result.stdout)
    }

    let sb = StringBuilder()
    sb.append("{\n")
    sb.append("  \"bomFormat\": \"CycloneDX\",\n")
    sb.append("  \"specVersion\": \"1.4\",\n")
    sb.append("  \"version\": 1,\n")
    sb.append("  \"metadata\": {\n")
    sb.append("    \"timestamp\": \"${timestamp_val}\",\n")
    sb.append("    \"tools\": [{\"vendor\": \"build_in_cangjie\", \"name\": \"cj-runner\", \"version\": \"1.0.0\"}],\n")
    sb.append("    \"component\": {\"type\": \"library\", \"name\": \"${name}\", \"version\": \"${version}\",\n")
    sb.append("      \"purl\": \"pkg:cangjie/${project_id}@${version}\", \"sha256\": \"${sha256}\"},\n")
    sb.append("    \"properties\": [\n")
    sb.append("      {\"name\": \"build_in_cangjie:platform\", \"value\": \"${platform}\"},\n")
    sb.append("      {\"name\": \"build_in_cangjie:arch\", \"value\": \"${arch}\"},\n")
    sb.append("      {\"name\": \"build_in_cangjie:artifact\", \"value\": \"${pkg_name}\"}\n")
    sb.append("    ]\n")
    sb.append("  },\n")
    sb.append("  \"components\": [\n")
    sb.append("    {\"type\": \"library\", \"name\": \"${name}\", \"version\": \"${version}\",\n")
    sb.append("     \"purl\": \"pkg:cangjie/${project_id}@${version}\", \"sha256\": \"${sha256}\"}")
    if (dependencies.size > 0) {
        sb.append(",\n")
        var first_dep = true
        for (dep in dependencies) {
            let dep_parts = dep.split("@", 2)
            let dep_name = dep_parts[0]
            var dep_ver = "*"
            if (dep_parts.size > 1) {
                dep_ver = dep_parts[1]
            }
            if (!first_dep) {
                sb.append(",\n")
            }
            sb.append("    {\"type\": \"library\", \"name\": \"${dep_name}\", \"version\": \"${dep_ver}\",\n")
            sb.append("     \"purl\": \"pkg:cangjie/${dep_name}@${dep_ver}\"}")
            first_dep = false
        }
    }
    sb.append("\n  ],\n")
    sb.append("  \"dependencies\": [\n")
    sb.append("    {\"ref\": \"pkg:cangjie/${project_id}@${version}\", \"dependsOn\": [")
    if (dependencies.size > 0) {
        var first_ref = true
        for (dep in dependencies) {
            let dep_parts = dep.split("@", 2)
            let dep_name = dep_parts[0]
            var dep_ver = "*"
            if (dep_parts.size > 1) {
                dep_ver = dep_parts[1]
            }
            if (!first_ref) {
                sb.append(", ")
            }
            sb.append("\"pkg:cangjie/${dep_name}@${dep_ver}\"")
            first_ref = false
        }
    }
    sb.append("]}\n")
    sb.append("  ]\n")
    sb.append("}\n")
    return sb.toString()
}

/**
 * 从 manifest 文本提取依赖行 (简易解析: dependencies: 段)
 * 返回 Array<String>: ["name@version", ...]
 */
func extract_deps_from_manifest(content: String): Array<String> {
    let deps = ArrayList<String>()
    var in_deps = false
    for (line in content.split("\n")) {
        let trimmed = str_trim(line)
        if (trimmed == "dependencies:" || trimmed.startsWith("dependencies:")) {
            if (!trimmed.startsWith("dependencies: [") && trimmed != "dependencies:") {
                continue
            }
            in_deps = true
            continue
        }
        if (in_deps) {
            if (line.startsWith("  ") || line.startsWith("\t")) {
                // "  - dep_name@1.2.3" 或 "  dep_name: version"
                if (trimmed.startsWith("- ")) {
                    deps.add(str_trim(trimmed[2..]))
                }
            } else {
                in_deps = false
            }
        }
    }
    return deps.toArray()
}