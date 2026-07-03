/**
 * cj-runner/src/types.cj
 * 共享类型定义 — 替代 Python 的字典/数据类
 */

package cjRunner

/**
 * 项目级 Manifest
 */
class ProjectManifest {
    var id: String = ""
    var name: String = ""
    var description: String = ""
    var repo_url: String = ""
    var license: String = "MIT"
    var cangjie_version: String = "1.0.5"
    var platforms: Array<String> = []
    var tags: Array<String> = []
    var build_status: String = "registered"
    var created_at: String = ""

    init() {}
}

/**
 * 版本级 Manifest
 */
class VersionManifest {
    var version: String = ""
    var cangjie_version: String = "1.0.5"
    var stdx_version: String = "0.1.0"
    var build_status: String = "registered"
    var dependencies: Array<String> = []
    var quality_gates: Array<String> = []  // ["G0:pending", "G1:pending", ...]

    init() {
        quality_gates = [
            "G0:pending",
            "G1:pending",
            "G2:pending",
            "G3:pending",
            "G4:pending",
        ]
    }
}

/**
 * 命令执行结果
 */
class ExecResult {
    let success: Bool
    let returncode: Int64
    let stdout: String
    let stderr: String

    init(success: Bool, returncode: Int64, stdout: String, stderr: String) {
        this.success = success
        this.returncode = returncode
        this.stdout = stdout
        this.stderr = stderr
    }
}

/**
 * 预扫描检查结果
 */
class ScanResult {
    let rule: String
    let severity: String  // "error" | "warning"
    let message: String
    let suggestion: String

    init(rule: String, severity: String, message: String, suggestion: String) {
        this.rule = rule
        this.severity = severity
        this.message = message
        this.suggestion = suggestion
    }
}
