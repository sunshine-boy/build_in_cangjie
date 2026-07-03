/**
 * cj-runner/src/config.cj
 * 全局配置常量 — 替代 Python config.py
 */

package cjRunner

// === 工具链命令 ===
let CJPM_CMD: String = "cjpm"
let CJC_CMD: String = "cjc"
let CJFMT_CMD: String = "cjfmt"
let CJLINT_CMD: String = "cjlint"
let CJCOV_CMD: String = "cjcov"

// === 构建步骤定义 ===
class BuildStep {
    let key: String
    let name: String

    init(key: String, name: String) {
        this.key = key
        this.name = name
    }
}

let BUILD_STEPS: Array<BuildStep> = [
    BuildStep("Step1",   "项目注册与源码获取"),
    BuildStep("Step2",   "依赖解析与安装"),
    BuildStep("Step2.5", "预构建风险扫描"),
    BuildStep("Step3",   "环境配置"),
    BuildStep("Step4",   "cjpm build 编译"),
    BuildStep("Step5",   "cjpm test 测试"),
    BuildStep("Step6",   "cjfmt + cjlint 检查"),
    BuildStep("Step7",   "cjcov 覆盖率"),
    BuildStep("Step8",   "打包归档"),
    BuildStep("Step9",   "部署验证"),
    BuildStep("Step10",  "收尾与质量门禁"),
]

// === 质量门禁 ===
class QualityGate {
    let id: String
    let desc: String

    init(id: String, desc: String) {
        this.id = id
        this.desc = desc
    }
}

let QUALITY_GATES: Array<QualityGate> = [
    QualityGate("G0", "干净构建验证"),
    QualityGate("G1", "产物完整性"),
    QualityGate("G2", "功能可用性"),
    QualityGate("G3", "可移植性"),
    QualityGate("G4", "档案完整性"),
]

// === 构建状态 ===
let BUILD_STATUS_REGISTERED: String = "registered"
let BUILD_STATUS_BUILDING: String   = "building"
let BUILD_STATUS_SUCCESS: String    = "success"
let BUILD_STATUS_PARTIAL: String    = "partial"
let BUILD_STATUS_BUILT: String      = "built"
let BUILD_STATUS_FAILED: String     = "failed"

// === 项目根目录（相对于可执行文件路径）===
let ARCHIVES_DIR_REL: String = "archives"
let BUILD_CONTEXT_DIR_REL: String = ".build-contexts"
