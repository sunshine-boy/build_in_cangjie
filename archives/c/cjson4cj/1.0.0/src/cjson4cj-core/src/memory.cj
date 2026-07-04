// cjson4cj-core: 内存管理 & 节点创建
// 上游对应: cJSON.c (cJSON_New_Item, cJSON_Delete, cJSON_CreateNull/True/False/Bool/Number/String/Raw/Array/Object,
//           cJSON_CreateStringReference, cJSON_CreateObjectReference, cJSON_CreateArrayReference,
//           cJSON_CreateIntArray/FloatArray/DoubleArray/StringArray,
//           cJSON_malloc, cJSON_free, cJSON_InitHooks)

package cjson4cj_core

// 内存钩子 (对应 struct cJSON_Hooks + cJSON_InitHooks)
// 仓颉使用 GC，无需 malloc/free；保留接口以兼容上游 API 形态
public class MemHooks {
    public var mallocFn: ?((Int64) -> ?Any) = None
    public var freeFn: ?((?Any) -> Unit) = None
    public init() {}
}

public var globalHooks: MemHooks = MemHooks()

// 初始化内存钩子 (对应 cJSON_InitHooks)
public func initHooks(hooks: ?MemHooks): Unit {
    if (let Some(h) <- hooks) {
        globalHooks.mallocFn = h.mallocFn
        globalHooks.freeFn = h.freeFn
    } else {
        globalHooks.mallocFn = None
        globalHooks.freeFn = None
    }
}

// 内存分配/释放占位 (对应 cJSON_malloc / cJSON_free)
// 仓颉原生 GC 管理，此处仅做兼容包装
public func cjMalloc(size: Int64): ?Any { None }
public func cjFree(obj: ?Any): Unit {}

// 新建空节点 (内部函数, 对应 static cJSON *cJSON_New_Item)
func newItem(): JsonNode {
    JsonNode()
}

// 释放整棵树 (对应 cJSON_Delete)
public func delete(node: ?JsonNode): Unit {
    var cur: ?JsonNode = node
    while (let Some(n) <- cur) {
        // 先递归释放子树
        delete(n.child)
        // 移向下一个兄弟
        let nxt = n.next
        // 断开链表引用
        n.prev = None
        n.next = None
        n.child = None
        cur = nxt
    }
}

// 创建各类节点 (对应 cJSON_CreateNull/True/False/Bool/Number/String/Raw/Array/Object)
public func createNull(): JsonNode {
    let n = newItem()
    n.nodeType = TNull
    n
}
public func createTrue(): JsonNode {
    let n = newItem()
    n.nodeType = TTrue
    n
}
public func createFalse(): JsonNode {
    let n = newItem()
    n.nodeType = TFalse
    n
}
public func createBool(b: Bool): JsonNode {
    let n = newItem()
    n.nodeType = if (b) { TTrue } else { TFalse }
    n
}
public func createNumber(num: Float64): JsonNode {
    let n = newItem()
    n.nodeType = TNumber
    n.valueNumber = num
    n
}
public func createString(s: String): JsonNode {
    let n = newItem()
    n.nodeType = TString
    n.valueString = s
    n
}
public func createRaw(raw: String): JsonNode {
    let n = newItem()
    n.nodeType = TRaw
    n.valueString = raw
    n
}
public func createArray(): JsonNode {
    let n = newItem()
    n.nodeType = TArray
    n
}
public func createObject(): JsonNode {
    let n = newItem()
    n.nodeType = TObject
    n
}

// 常量引用节点 (对应 cJSON_CreateStringReference / ObjectReference / ArrayReference)
// 引用节点 isReference=true，释放时不释放 valueString
public func createStringReference(s: String): JsonNode {
    let n = newItem()
    n.nodeType = TString
    n.valueString = s
    n.isReference = true
    n
}
public func createObjectReference(child: JsonNode): JsonNode {
    let n = newItem()
    n.nodeType = TObject
    n.child = child
    n.isReference = true
    n
}
public func createArrayReference(child: JsonNode): JsonNode {
    let n = newItem()
    n.nodeType = TArray
    n.child = child
    n.isReference = true
    n
}

// 从数组创建 (对应 cJSON_CreateIntArray/FloatArray/DoubleArray/StringArray)
public func createIntArray(numbers: Array<Int64>): JsonNode {
    let arr = createArray()
    for (v in numbers) {
        let _ = addItemToArray(arr, createNumber(Float64(v)))
    }
    arr
}
public func createFloatArray(numbers: Array<Float32>): JsonNode {
    let arr = createArray()
    for (v in numbers) {
        let _ = addItemToArray(arr, createNumber(Float64(v)))
    }
    arr
}
public func createDoubleArray(numbers: Array<Float64>): JsonNode {
    let arr = createArray()
    for (v in numbers) {
        let _ = addItemToArray(arr, createNumber(v))
    }
    arr
}
public func createStringArray(strings: Array<String>): JsonNode {
    let arr = createArray()
    for (s in strings) {
        let _ = addItemToArray(arr, createString(s))
    }
    arr
}
