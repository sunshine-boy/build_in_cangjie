/**
 * cj-runner/src/finish_ext.cj
 * 收尾增强 — 替代 Python edit_tracker.py + workflow_checks.py (基础版)
 *
 * 职责:
 *  1. 编辑追踪: 对比 src 目录文件 SHA256 与基线快照, 报告变更
 *  2. W4 工作流检查: 知识图谱 KV/MD 配套完整性检查
 */

package cjRunner

import std.collection.*
import std.fs.*
import std.io.*
import std.process.*

/**
 * 编辑追踪快照文件路径 {ver_path}/.edit-tracker.json
 * 存储格式(简化 JSON, 每行 "rel_path = sha256"):
 *   version: 1
 *   baseline:
 *     <rel_path>=<sha256>
 */
func edit_tracker_path(ver_path: String): String {
    return "${ver_path}/.edit-tracker.json"
}

/**
 * 计算文件 SHA256 (复用 package.cj)
 */
func _file_sha256_cj(filepath: String): String {
    return sha256_file(filepath)
}

/**
 * 扫描 src 目录下全部文件列表
 * 返回 Array<String>: 相对路径 (排除 .git / build / target)
 */
func _scan_src_files(src_dir: String): Array<String> {
    let skip_dirs = ["", ".git", "build", "target", "__pycache__"]
    let result = run_cmd("find ${src_dir} -type f -not -path '*/.git/*' -not -path '*/build/*' -not -path '*/target/*' 2>/dev/null",
                         ".", 15)
    if (!result.success || result.stdout == "") {
        return []
    }
    let files = result.stdout.split("\n")
    let rels = ArrayList<String>()
    for (f in files) {
        let trimmed = str_trim(f)
        if (trimmed == "") {
            continue
        }
        // 转为相对路径
        var rel = trimmed
        if (trimmed.startsWith(src_dir + "/")) {
            rel = trimmed[src_dir.size + 1..]
        }
        if (_should_skip_fs_entry(rel)) {
            continue
        }
        rels.add(rel)
    }
    return rels.toArray()
}

/**
 * 判断条目是否需要跳过编辑追踪
 */
func _should_skip_fs_entry(name: String): Bool {
    if (name.startsWith(".")) {
        return true
    }
    if (name.endsWith(".cjo") || name.endsWith(".pyc")) {
        return true
    }
    if (name == "manifest.yaml" || name.endsWith(".edit-tracker.json")) {
        return true
    }
    return false
}

/**
 * 读取基线 (简化 JSON: "rel_path=sha256" 每行)
 */
func _read_baseline(ver_path: String): HashMap<String, String> {
    let result = HashMap<String, String>()
    let tracker_path = edit_tracker_path(ver_path)
    if (!path_exists(tracker_path)) {
        return result
    }
    let content = read_text(tracker_path)
    var in_baseline = false
    for (line in content.split("\n")) {
        let trimmed = str_trim(line)
        if (trimmed == "baseline:") {
            in_baseline = true
            continue
        }
        if (in_baseline) {
            if (trimmed == "" || trimmed == "version: 1") {
                continue
            }
            let eq = trimmed.indexOf("=")
            match (eq) {
                case Some(idx) =>
                    let key = str_trim(trimmed[0..idx])
                    let value = str_trim(trimmed[idx + 1..])
                    if (key != "") {
                        result[key] = value
                    }
                case None => ()
            }
        }
    }
    return result
}

/**
 * 写入基线
 */
func _write_baseline(ver_path: String, baseline: HashMap<String, String>,
                     now: String) {
    let sb = StringBuilder()
    sb.append("{\n")
    sb.append("  \"version\": 1,\n")
    sb.append("  \"scanned_at\": \"${now}\",\n")
    sb.append("  \"baseline\": {\n")
    var first = true
    for (key in baseline.keys()) {
        if (!first) {
            sb.append(",\n")
        }
        sb.append("    \"${key}\": \"${baseline[key]}\"")
        first = false
    }
    sb.append("\n  }\n")
    sb.append("}\n")
    write_text(edit_tracker_path(ver_path), sb.toString())
}

/**
 * 编辑追踪扫描: 与基线比对新旧文件
 * 返回 Array<String>: 变更摘要行
 */
func edit_tracker_scan(ver_path: String, src_dir: String): Array<String> {
    let changes = ArrayList<String>()
    if (!is_dir(src_dir)) {
        return changes.toArray()
    }

    let baseline = _read_baseline(ver_path)
    let now = timestamp()

    // 1. 已修改: 与基线 sha256 不一致
    let files = _scan_src_files(src_dir)
    var edited_count: Int64 = 0
    var added_count: Int64 = 0
    var deleted_count: Int64 = 0

    let new_baseline = HashMap<String, String>()
    for (rel in files) {
        if (_should_skip_fs_entry(rel)) {
            continue
        }
        let abs_path = "${src_dir}/${rel}"
        let hash = _file_sha256_cj(abs_path)
        new_baseline[rel] = hash
        if (baseline.keys().contains(rel)) {
            // 跳过文件大小的对比, 直接看哈希是否变化
            var skip = false
            if (hash == "") {
                skip = true
            }
            if (!skip && baseline[rel] != hash) {
                edited_count += 1
            }
        } else {
            // 新增文件
            if (hash != "") {
                added_count += 1
            }
        }
    }

    // 2. 已删除: 基线存在但当前不存在
    for (rel in baseline.keys()) {
        if (!baseline.keys().isEmpty() && rel != "") {
            let still_exists = path_exists("${src_dir}/${rel}")
            if (!still_exists) {
                deleted_count += 1
            }
        }
    }

    if (edited_count > 0) {
        changes.add("已修改 ${edited_count} 个文件")
    }
    if (added_count > 0) {
        changes.add("新增 ${added_count} 个文件")
    }
    if (deleted_count > 0) {
        changes.add("删除 ${deleted_count} 个文件")
    }

    // 写入新基线 (含 scanned_at)
    _write_baseline(ver_path, new_baseline, now)

    if (changes.size == 0) {
        changes.add("无源码变更")
    }
    return changes.toArray()
}

/**
 * W4 知识图谱完整性检查
 * 检查 knowledge/graph 目录下 .kv 与 knowledge/doc 目录下 .md 是否配套
 * 返回 Bool: 通过
 */
func check_knowledge_integrity(repo_root: String): Bool {
    print_status("W4: 检查知识图谱完整性...", "STEP")

    let graph_dir = "${repo_root}/knowledge/graph"
    let doc_dir = "${repo_root}/knowledge/doc"

    if (!is_dir(graph_dir)) {
        print_status("W4 ❌ 知识图谱目录不存在: ${graph_dir}", "ERROR")
        return false
    }
    if (!is_dir(doc_dir)) {
        print_status("W4 ❌ 知识文档目录不存在: ${doc_dir}", "ERROR")
        return false
    }

    // 收集 KV 和 MD 文件 (去扩展名, 去下划线前缀)
    let kv_list = _ls_names_by_ext(graph_dir, ".kv")
    let md_list = _ls_names_by_ext(doc_dir, ".md")

    // 构建集合
    let kv_ids = _only_ids(kv_list)
    let md_ids = _only_ids(md_list)

    var issues = ArrayList<String>()
    var missing_md = ArrayList<String>()
    var missing_kv = ArrayList<String>()

    for (id in kv_ids) {
        if (!md_ids.contains(id)) {
            missing_md.add(id)
        }
    }
    for (id in md_ids) {
        if (!kv_ids.contains(id)) {
            missing_kv.add(id)
        }
    }
    for (id in missing_md) {
        issues.add("缺 MD 文件: ${id}")
    }
    for (id in missing_kv) {
        issues.add("缺 KV 文件: ${id}")
    }

    print_status("W4: 共 ${kv_ids.size} 个 KV 条目, ${md_ids.size} 个 MD 文档", "INFO")

    if (issues.size == 0) {
        print_status("W4 ✅ 通过: 所有条目配套完整", "OK")
        return true
    } else {
        var shown: Int64 = 0
        for (issue in issues) {
            if (shown >= 3) { break }
            print_status("W4 ⚠  ${issue}", "WARN")
            shown += 1
        }
        if (issues.size > 3) {
            print_status("W4 ⚠  另有 ${issues.size - 3} 项...", "WARN")
        }
        return false
    }
}

/**
 * 列出目录下指定扩展名的文件名 (不含扩展名, 排除 _ 前缀)
 */
func _ls_names_by_ext(dir_path: String, ext: String): Array<String> {
    let names = ArrayList<String>()
    if (!is_dir(dir_path)) {
        return names.toArray()
    }
    let fileInfos = Directory.readFrom(dir_path)
    for (info in fileInfos) {
        if (!info.isDirectory() && info.name.endsWith(ext)) {
            names.add(info.name)
        }
    }
    return names.toArray()
}

/**
 * 提取 ID: 去掉扩展名, 排除 _ 前缀 (模板/草稿)
 */
func _only_ids(names: Array<String>): Array<String> {
    let ids = ArrayList<String>()
    for (n in names) {
        if (n.startsWith("_")) {
            continue
        }
        match (n.lastIndexOf(".")) {
            case Some(dot) => ids.add(n[0..dot])
            case None => ids.add(n)
        }
    }
    return ids.toArray()
}

/**
 * 扫描 src 下 .cj 文件数 + TODO/未实现 计数 (G5 辅助)
 * 返回 Array<String>: [模块数, TODO数]
 */
func scan_source_stats(src_dir: String): Array<String> {
    let cj_result = run_cmd("find ${src_dir} -name '*.cj' 2>/dev/null | wc -l", ".", 15)
    var cj_count = "0"
    if (cj_result.success) {
        cj_count = str_trim(cj_result.stdout)
    }
    let todo_result = run_cmd("find ${src_dir} -name '*.cj' -exec grep -l \"TODO\\|FIXME\\|未实现\\|待完成\" {} + 2>/dev/null | wc -l",
        ".", 30)
    var todo_count = "0"
    if (todo_result.success) {
        todo_count = str_trim(todo_result.stdout)
    }
    return [cj_count, todo_count]
}