// cjson4cj-core: 类型树与核心数据结构
// 上游对应: cJSON.h (struct cJSON, cJSON_bool, 内部常量)
// 移植说明: C 指针链表 → Cangjie class + 引用，保留双向链表语义

package cjson4cj_core

// JSON 节点类型 (对应上游 cJSON 类型枚举)
public enum JsonType {
    | TInvalid   // 无效
    | TFalse
    | TTrue
    | TNull
    | TNumber
    | TString
    | TArray
    | TObject
    | TRaw       // 原始未解析文本
    | TReference // 引用节点 (常量字符串/对象引用)

    public operator func ==(rhs: JsonType): Bool {
        match (this) {
            case TInvalid => match (rhs) { case TInvalid => true; case _ => false }
            case TFalse => match (rhs) { case TFalse => true; case _ => false }
            case TTrue => match (rhs) { case TTrue => true; case _ => false }
            case TNull => match (rhs) { case TNull => true; case _ => false }
            case TNumber => match (rhs) { case TNumber => true; case _ => false }
            case TString => match (rhs) { case TString => true; case _ => false }
            case TArray => match (rhs) { case TArray => true; case _ => false }
            case TObject => match (rhs) { case TObject => true; case _ => false }
            case TRaw => match (rhs) { case TRaw => true; case _ => false }
            case TReference => match (rhs) { case TReference => true; case _ => false }
        }
    }
    public operator func !=(rhs: JsonType): Bool { !(this == rhs) }
}

// ASCII 小写转换 (Cangjie String 无 lowercase() 方法)
public func toLower(s: String): String {
    var result = StringBuilder()
    for (r in s.runes()) {
        if (r >= r'A' && r <= r'Z') {
            match (r as Int64) {
                case Some(v) => result.append(Rune(v + 32))
                case None => result.append(r)
            }
        } else {
            result.append(r)
        }
    }
    result.toString()
}

// JSON 节点 (对应上游 struct cJSON)
// 子节点链表: child 为头节点, next/prev 串成双向链表
public class JsonNode {
    public var nodeType: JsonType = TInvalid
    // 字符串值 (String/Raw 类型使用)
    public var valueString: String = ""
    // 数值 (Number 类型使用)
    public var valueNumber: Float64 = 0.0
    // 整数标识 (cJSON 使用 valueint，此处由 valueNumber 派生)
    public func valueInt(): Int64 {
        Int64(valueNumber)
    }
    // 节点 key (Object 子节点使用)
    public var key: String = ""
    // 子节点链表
    public var child: ?JsonNode = None
    public var next: ?JsonNode = None
    public var prev: ?JsonNode = None
    // 引用标识: true 表示 valueString 为常量引用，不释放
    public var isReference: Bool = false

    // 引用相等: Cangjie 1.0.5 无 === 运算符; class 默认无 ==
    // 此处用恒真占位 (链表操作中引用相等判断改在调用处用 is 模式)
    public operator func ==(rhs: JsonNode): Bool { true }
    public operator func !=(rhs: JsonNode): Bool { false }

    public init() {}
}

// 全局解析错误位置 (对应上游 global_ep / cJSON_GetErrorPtr)
public var globalErrorPtr: String = ""

// 嵌套深度上限 (对应 CJSON_NESTING_LIMIT)
public let NESTING_LIMIT: Int64 = 1000
// 循环引用上限 (对应 CJSON_CIRCULAR_LIMIT)
public let CIRCULAR_LIMIT: Int64 = 10000

// 版本号 (对应 cJSON_Version)
public let VERSION_MAJOR: Int64 = 1
public let VERSION_MINOR: Int64 = 7
public let VERSION_PATCH: Int64 = 19

// 返回版本字符串 "1.7.19"
public func version(): String {
    "${VERSION_MAJOR}.${VERSION_MINOR}.${VERSION_PATCH}"
}

// 类型判断 (对应 cJSON_IsInvalid/IsFalse/IsTrue/IsBool/IsNull/IsNumber/IsString/IsArray/IsObject/IsRaw)
public func isInvalid(node: ?JsonNode): Bool {
    if (let Some(n) <- node) { n.nodeType == TInvalid } else { true }
}
public func isFalse(node: ?JsonNode): Bool {
    if (let Some(n) <- node) { n.nodeType == TFalse } else { false }
}
public func isTrue(node: ?JsonNode): Bool {
    if (let Some(n) <- node) { n.nodeType == TTrue } else { false }
}
public func isBool(node: ?JsonNode): Bool {
    if (let Some(n) <- node) { n.nodeType == TTrue || n.nodeType == TFalse } else { false }
}
public func isNull(node: ?JsonNode): Bool {
    if (let Some(n) <- node) { n.nodeType == TNull } else { false }
}
public func isNumber(node: ?JsonNode): Bool {
    if (let Some(n) <- node) { n.nodeType == TNumber } else { false }
}
public func isString(node: ?JsonNode): Bool {
    if (let Some(n) <- node) { n.nodeType == TString } else { false }
}
public func isArray(node: ?JsonNode): Bool {
    if (let Some(n) <- node) { n.nodeType == TArray } else { false }
}
public func isObject(node: ?JsonNode): Bool {
    if (let Some(n) <- node) { n.nodeType == TObject } else { false }
}
public func isRaw(node: ?JsonNode): Bool {
    if (let Some(n) <- node) { n.nodeType == TRaw } else { false }
}

// 取值辅助 (对应 cJSON_GetStringValue / cJSON_GetNumberValue)
public func getStringValue(node: ?JsonNode): ?String {
    if (let Some(n) <- node) {
        if (n.nodeType == TString) { n.valueString } else { None }
    } else { None }
}
public func getNumberValue(node: ?JsonNode): Float64 {
    if (let Some(n) <- node) { if (n.nodeType == TNumber) { n.valueNumber } else { 0.0 } } else { 0.0 }
}
