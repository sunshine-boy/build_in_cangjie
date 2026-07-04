// cjson4cj-core: 打印器
// 上游对应: cJSON.c (print_value, print_string, print_string_ptr, print_number,
//           print_object, print_array, cJSON_Print, cJSON_PrintUnformatted,
//           cJSON_PrintBuffered, cJSON_PrintPreallocated)
// 移植说明: C 输出缓冲指针 → Cangjie StringBuilder

package cjson4cj_core

// 打印配置
class PrintConfig {
    var format: Bool = true   // true=格式化, false=紧凑
    var prebuffer: Int64 = 0
    public init() {}
}

// 格式化打印 (对应 cJSON_Print)
public func print(item: ?JsonNode): String {
    if (let Some(n) <- item) {
        let sb = StringBuilder()
        printValue(n, sb, PrintConfig())
        sb.toString()
    } else { "" }
}

// 紧凑打印 (对应 cJSON_PrintUnformatted)
public func printUnformatted(item: ?JsonNode): String {
    if (let Some(n) <- item) {
        let sb = StringBuilder()
        let cfg = PrintConfig()
        cfg.format = false
        printValue(n, sb, cfg)
        sb.toString()
    } else { "" }
}

// 缓冲打印 (对应 cJSON_PrintBuffered, prebuffer 在仓颉中无意义, 直接生成)
public func printBuffered(item: ?JsonNode, prebuffer: Int64, fmt: Bool): String {
    if (let Some(n) <- item) {
        let sb = StringBuilder()
        let cfg = PrintConfig()
        cfg.format = fmt
        cfg.prebuffer = prebuffer
        printValue(n, sb, cfg)
        sb.toString()
    } else { "" }
}

// 预分配打印 (对应 cJSON_PrintPreallocated)
// 仓颉中无法写入调用方缓冲; 返回 true 表示生成成功, 调用方需自行拷贝
public func printPreallocated(item: JsonNode, buffer: String, length: Int64, format: Bool): Bool {
    let s = if (format) { print(item) } else { printUnformatted(item) }
    s.toRuneArray().size <= length
}

// 内部: 递归打印值 (对应 print_value)
func printValue(node: JsonNode, sb: StringBuilder, cfg: PrintConfig): Unit {
    match (node.nodeType) {
        case TNull => sb.append("null")
        case TTrue => sb.append("true")
        case TFalse => sb.append("false")
        case TNumber => printNumber(node, sb)
        case TString => printString(node, sb)
        case TRaw => sb.append(node.valueString)
        case TArray => printArray(node, sb, cfg, 0)
        case TObject => printObject(node, sb, cfg, 0)
        case _ => sb.append("null")
    }
}

// 打印数字 (对应 print_number)
func printNumber(node: JsonNode, sb: StringBuilder): Unit {
    let v = node.valueNumber
    // 整数判断
    if (v == Float64(Int64(v))) {
        sb.append("${Int64(v)}")
    } else {
        // 浮点: 用仓颉默认格式, 上游用 %1.15g
        sb.append("${v}")
    }
}

// 打印字符串 (对应 print_string_ptr)
func printString(node: JsonNode, sb: StringBuilder): Unit {
    sb.append(r'\"')
    var iter = node.valueString.runes()
    while (let Some(c) <- iter.next()) {
        match (c) {
            case r'\"' => sb.append("\\\"")
            case r'\\' => sb.append("\\\\")
            case r'\b' => sb.append("\\b")
            case r'\f' => sb.append("\\f")
            case r'\n' => sb.append("\\n")
            case r'\r' => sb.append("\\r")
            case r'\t' => sb.append("\\t")
            case _ =>
                // 上游对 < 0x20 的控制字符输出 \u00XX
                if (c < r' ') {
                    sb.append("\\u${padHex4(Int32(runeToInt(c)))}")
                } else {
                    sb.append(c)
                }
        }
    }
    sb.append(r'\"')
}

// \uXXXX 4位十六进制补零
func padHex4(v: Int32): String {
    var s = toHex(Int64(v))
    while (s.toRuneArray().size < 4) { s = "0" + s }
    s
}

// Int64 → 十六进制字符串 (Cangjie 1.0.5 无 toHexString)
func toHex(v: Int64): String {
    if (v == 0) { return "0" }
    var n = v
    var result = StringBuilder()
    var digits = "0123456789abcdef"
    var dgts = digits.toRuneArray()
    while (n > 0) {
        let d = Int64(n % 16)
        result.append(dgts[d])
        n = n / 16
    }
    // 反转
    let arr = result.toString().toRuneArray()
    var rev = StringBuilder()
    for (i in 0..arr.size) {
        rev.append(arr[arr.size - 1 - i])
    }
    rev.toString()
}

// 打印数组 (对应 print_array)
func printArray(node: JsonNode, sb: StringBuilder, cfg: PrintConfig, depth: Int64): Unit {
    sb.append(r'[')
    if (cfg.format) { sb.append(r'\n') }
    var cur = node.child
    var first = true
    while (let Some(c) <- cur) {
        if (!first) {
            sb.append(r',')
            if (cfg.format) { sb.append(r'\n') }
        }
        first = false
        if (cfg.format) { indent(sb, depth + 1) }
        printValueChild(c, sb, cfg, depth + 1)
        cur = c.next
    }
    if (cfg.format) { sb.append(r'\n'); indent(sb, depth) }
    sb.append(r']')
}

// 打印对象 (对应 print_object)
func printObject(node: JsonNode, sb: StringBuilder, cfg: PrintConfig, depth: Int64): Unit {
    sb.append(r'{')
    if (cfg.format) { sb.append(r'\n') }
    var cur = node.child
    var first = true
    while (let Some(c) <- cur) {
        if (!first) {
            sb.append(r',')
            if (cfg.format) { sb.append(r'\n') }
        }
        first = false
        if (cfg.format) { indent(sb, depth + 1) }
        // key
        sb.append(r'\"')
        sb.append(c.key)
        sb.append(r'\"')
        if (cfg.format) { sb.append(": ") } else { sb.append(r':') }
        printValueChild(c, sb, cfg, depth + 1)
        cur = c.next
    }
    if (cfg.format) { sb.append(r'\n'); indent(sb, depth) }
    sb.append(r'}')
}

// 递归子节点 (内部辅助)
func printValueChild(node: JsonNode, sb: StringBuilder, cfg: PrintConfig, depth: Int64): Unit {
    match (node.nodeType) {
        case TArray => printArray(node, sb, cfg, depth)
        case TObject => printObject(node, sb, cfg, depth)
        case _ => printValue(node, sb, cfg)
    }
}

// 缩进 (上游默认 1 空格)
func indent(sb: StringBuilder, depth: Int64): Unit {
    for (_ in 0..depth) { sb.append(r'\t') }
}
