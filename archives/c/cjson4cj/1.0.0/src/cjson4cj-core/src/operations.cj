// cjson4cj-core: 链表操作 / 增删改 / 遍历 / 比较 / 复制
// 上游对应: cJSON.c
//   cJSON_GetArraySize, cJSON_GetArrayItem, cJSON_GetObjectItem, cJSON_GetObjectItemCaseSensitive,
//   cJSON_HasObjectItem,
//   cJSON_AddItemToArray, cJSON_AddItemToObject, cJSON_AddItemToObjectCS,
//   cJSON_AddItemReferenceToArray, cJSON_AddItemReferenceToObject,
//   cJSON_DetachItemViaPointer, cJSON_DetachItemFromArray, cJSON_DeleteItemFromArray,
//   cJSON_DetachItemFromObject, cJSON_DetachItemFromObjectCaseSensitive,
//   cJSON_DeleteItemFromObject, cJSON_DeleteItemFromObjectCaseSensitive,
//   cJSON_InsertItemInArray,
//   cJSON_ReplaceItemViaPointer, cJSON_ReplaceItemInArray,
//   cJSON_ReplaceItemInObject, cJSON_ReplaceItemInObjectCaseSensitive,
//   cJSON_Duplicate, cJSON_Compare,
//   cJSON_AddNullToObject/True/False/Bool/Number/String/Raw/Object/Array,
//   cJSON_SetNumberHelper, cJSON_SetValuestring

package cjson4cj_core

// 数组大小 (对应 cJSON_GetArraySize)
public func getArraySize(array: ?JsonNode): Int64 {
    if (let Some(a) <- array) {
        var count: Int64 = 0
        var cur = a.child
        while (let Some(c) <- cur) {
            count++
            cur = c.next
        }
        count
    } else { 0 }
}

// 数组按索引取项 (对应 cJSON_GetArrayItem)
public func getArrayItem(array: ?JsonNode, index: Int64): ?JsonNode {
    if (let Some(a) <- array) {
        if (index < 0) { return None }
        var cur = a.child
        var i: Int64 = 0
        while (let Some(c) <- cur) {
            if (i == index) { return c }
            i++
            cur = c.next
        }
        None
    } else { None }
}

// 对象按键取项 (对应 cJSON_GetObjectItem, 默认大小写不敏感)
public func getObjectItem(obj: ?JsonNode, key: String): ?JsonNode {
    getObjectItemImpl(obj, key, false)
}

// 实际实现
public func getObjectItemImpl(obj: ?JsonNode, key: String, caseSensitive: Bool): ?JsonNode {
    if (let Some(o) <- obj) {
        var cur = o.child
        let target = if (caseSensitive) { key } else { toLower(key) }
        while (let Some(c) <- cur) {
            let k = if (caseSensitive) { c.key } else { toLower(c.key) }
            if (k == target) { return c }
            cur = c.next
        }
        None
    } else { None }
}

// 大小写敏感取项 (对应 cJSON_GetObjectItemCaseSensitive)
public func getObjectItemCaseSensitive(obj: ?JsonNode, key: String): ?JsonNode {
    getObjectItemImpl(obj, key, true)
}

// 重新定义 getObjectItem 走大小写不敏感 (修正上面占位)
public func getObjectItemCI(obj: ?JsonNode, key: String): ?JsonNode {
    getObjectItemImpl(obj, key, false)
}

// 是否存在某键 (对应 cJSON_HasObjectItem)
public func hasObjectItem(obj: ?JsonNode, key: String): Bool {
    match (getObjectItemCI(obj, key)) {
        case Some(_) => true
        case None => false
    }
}

// 追加到数组尾 (对应 cJSON_AddItemToArray)
public func addItemToArray(array: JsonNode, item: JsonNode): Bool {
    if (array.nodeType != TArray) { return false }
    // 解除 item 既有链表关系
    item.prev = None
    item.next = None
    if (let Some(head) <- array.child) {
        // 找到尾节点
        var tail: JsonNode = head
        while (let Some(n) <- tail.next) { tail = n }
        tail.next = item
        item.prev = tail
    } else {
        array.child = item
    }
    true
}

// 添加到对象 (对应 cJSON_AddItemToObject, 大小写不敏感)
public func addItemToObject(obj: JsonNode, key: String, item: JsonNode): Bool {
    if (obj.nodeType != TObject) { return false }
    item.key = key
    item.prev = None
    item.next = None
    if (let Some(head) <- obj.child) {
        var tail: JsonNode = head
        while (let Some(n) <- tail.next) { tail = n }
        tail.next = item
        item.prev = tail
    } else {
        obj.child = item
    }
    true
}

// 大小写敏感添加 (对应 cJSON_AddItemToObjectCS)
public func addItemToObjectCS(obj: JsonNode, key: String, item: JsonNode): Bool {
    // CS 版本要求键不重复且精确匹配；这里语义等同 AddItemToObject，键精确保留
    addItemToObject(obj, key, item)
}

// 引用添加 (对应 cJSON_AddItemReferenceToArray / Object)
public func addItemReferenceToArray(array: JsonNode, item: JsonNode): Bool {
    // 引用语义: 用 Reference 节点包装
    let ref = createArrayReference(item)
    addItemToArray(array, ref)
}
public func addItemReferenceToObject(obj: JsonNode, key: String, item: JsonNode): Bool {
    let ref = createObjectReference(item)
    addItemToObject(obj, key, ref)
}

// 通过指针分离 (对应 cJSON_DetachItemViaPointer)
public func detachItemViaPointer(parent: ?JsonNode, item: JsonNode): ?JsonNode {
    if (let Some(p) <- parent) {
        // 从 parent.child 链表中摘除 item
        if (let Some(head) <- p.child) {
            if (head == item) {
                p.child = item.next
                if (let Some(n) <- item.next) { n.prev = None }
            } else {
                if (let Some(prv) <- item.prev) { prv.next = item.next }
                if (let Some(nxt) <- item.next) { nxt.prev = item.prev }
            }
        }
        item.prev = None
        item.next = None
        item
    } else { None }
}

// 按索引分离 (对应 cJSON_DetachItemFromArray)
public func detachItemFromArray(array: ?JsonNode, which: Int64): ?JsonNode {
    if (let Some(a) <- array) {
        if (let Some(item) <- getArrayItem(a, which)) {
            detachItemViaPointer(a, item)
        } else { None }
    } else { None }
}

// 按索引删除 (对应 cJSON_DeleteItemFromArray)
public func deleteItemFromArray(array: ?JsonNode, which: Int64): Unit {
    if (let Some(d) <- detachItemFromArray(array, which)) {
        delete(d)
    }
}

// 按键分离 (对应 cJSON_DetachItemFromObject, 大小写不敏感)
public func detachItemFromObject(obj: ?JsonNode, key: String): ?JsonNode {
    if (let Some(o) <- obj) {
        if (let Some(item) <- getObjectItemCI(o, key)) {
            detachItemViaPointer(o, item)
        } else { None }
    } else { None }
}
// 大小写敏感分离 (对应 cJSON_DetachItemFromObjectCaseSensitive)
public func detachItemFromObjectCaseSensitive(obj: ?JsonNode, key: String): ?JsonNode {
    if (let Some(o) <- obj) {
        if (let Some(item) <- getObjectItemCaseSensitive(o, key)) {
            detachItemViaPointer(o, item)
        } else { None }
    } else { None }
}

// 按键删除 (对应 cJSON_DeleteItemFromObject / CaseSensitive)
public func deleteItemFromObject(obj: ?JsonNode, key: String): Unit {
    if (let Some(d) <- detachItemFromObject(obj, key)) { delete(d) }
}
public func deleteItemFromObjectCaseSensitive(obj: ?JsonNode, key: String): Unit {
    if (let Some(d) <- detachItemFromObjectCaseSensitive(obj, key)) { delete(d) }
}

// 插入到指定索引 (对应 cJSON_InsertItemInArray, 已有项右移)
public func insertItemInArray(array: ?JsonNode, which: Int64, newitem: JsonNode): Bool {
    if (let Some(a) <- array) {
        if (which <= 0) {
            // 插到头部
            if (let Some(head) <- a.child) {
                newitem.next = head
                head.prev = newitem
                a.child = newitem
            } else {
                a.child = newitem
            }
            return true
        }
        if (let Some(cur) <- getArrayItem(a, which)) {
            // 插在 cur 之前
            newitem.prev = cur.prev
            newitem.next = cur
            if (let Some(prv) <- cur.prev) { prv.next = newitem }
            else { a.child = newitem }
            cur.prev = newitem
            return true
        }
        // 索引越界则尾插
        return addItemToArray(a, newitem)
    }
    false
}

// 通过指针替换 (对应 cJSON_ReplaceItemViaPointer)
public func replaceItemViaPointer(parent: ?JsonNode, item: JsonNode, replacement: JsonNode): Bool {
    if (let Some(p) <- parent) {
        replacement.prev = item.prev
        replacement.next = item.next
        replacement.key = item.key
        if (let Some(prv) <- item.prev) { prv.next = replacement }
        else { p.child = replacement }
        if (let Some(nxt) <- item.next) { nxt.prev = replacement }
        item.prev = None
        item.next = None
        true
    } else { false }
}

// 按索引替换 (对应 cJSON_ReplaceItemInArray)
public func replaceItemInArray(array: ?JsonNode, which: Int64, newitem: JsonNode): Bool {
    if (let Some(a) <- array) {
        if (let Some(item) <- getArrayItem(a, which)) {
            replaceItemViaPointer(a, item, newitem)
        } else { false }
    } else { false }
}

// 按键替换 (对应 cJSON_ReplaceItemInObject / CaseSensitive)
public func replaceItemInObject(obj: ?JsonNode, key: String, newitem: JsonNode): Bool {
    if (let Some(o) <- obj) {
        if (let Some(item) <- getObjectItemCI(o, key)) {
            newitem.key = key
            replaceItemViaPointer(o, item, newitem)
        } else { false }
    } else { false }
}
public func replaceItemInObjectCaseSensitive(obj: ?JsonNode, key: String, newitem: JsonNode): Bool {
    if (let Some(o) <- obj) {
        if (let Some(item) <- getObjectItemCaseSensitive(o, key)) {
            newitem.key = key
            replaceItemViaPointer(o, item, newitem)
        } else { false }
    } else { false }
}

// 深拷贝 (对应 cJSON_Duplicate)
public func duplicate(item: ?JsonNode, recurse: Bool): ?JsonNode {
    if (let Some(n) <- item) {
        let copy = newItem()
        copy.nodeType = n.nodeType
        copy.valueString = n.valueString
        copy.valueNumber = n.valueNumber
        copy.key = n.key
        copy.isReference = n.isReference
        if (recurse) {
            if (let Some(c) <- n.child) {
                var cur: JsonNode = c
                while (true) {
                    let _ = addItemToArrayOrObject(copy, duplicate(cur, true))
                    if (let Some(nx) <- cur.next) { cur = nx } else { break }
                }
            }
        }
        copy
    } else { None }
}

// 内部辅助: 根据父类型追加 (Array 用 addItemToArray, Object 用 addItemToObject)
func addItemToArrayOrObject(parent: JsonNode, child: ?JsonNode): Bool {
    if (let Some(c) <- child) {
        if (parent.nodeType == TArray) { addItemToArray(parent, c) }
        else if (parent.nodeType == TObject) { addItemToObject(parent, c.key, c) }
        else { false }
    } else { false }
}

// 比较 (对应 cJSON_Compare, case_sensitive 控制键名比较)
public func compare(a: ?JsonNode, b: ?JsonNode, caseSensitive: Bool): Bool {
    match (a) {
        case None => match (b) { case None => true; case _ => false }
        case Some(x) => match (b) { case None => false; case Some(y) => compareNodes(x, y, caseSensitive) }
    }
}

func compareNodes(x: JsonNode, y: JsonNode, caseSensitive: Bool): Bool {
    if (x.nodeType != y.nodeType) { return false }
    match (x.nodeType) {
        case TNumber => x.valueNumber == y.valueNumber
        case TString => x.valueString == y.valueString
        case TRaw => x.valueString == y.valueString
        case TTrue | TFalse | TNull => true
        case TArray | TObject =>
            // 子节点数量一致
            let sa = getArraySize(x)
            let sb = getArraySize(y)
            if (sa != sb) { return false }
            var ca = x.child
            var cb = y.child
            var ok = true
            while (let Some(na) <- ca) {
                match (cb) {
                    case Some(nb) =>
                        // Object 比较键名
                        if (x.nodeType == TObject) {
                            let ka = if (caseSensitive) { na.key } else { toLower(na.key) }
                            let kb = if (caseSensitive) { nb.key } else { toLower(nb.key) }
                            if (ka != kb) { ok = false; break }
                        }
                        if (!compareNodes(na, nb, caseSensitive)) { ok = false; break }
                        ca = na.next
                        cb = nb.next
                    case None => ok = false; break
                }
            }
            ok
        case _ => false
    }
}

// Add*ToObject 便捷构造 (对应 cJSON_AddNullToObject ... AddArrayToObject)
public func addNullToObject(obj: JsonNode, name: String): ?JsonNode {
    let n = createNull()
    if (addItemToObject(obj, name, n)) { n } else { None }
}
public func addTrueToObject(obj: JsonNode, name: String): ?JsonNode {
    let n = createTrue()
    if (addItemToObject(obj, name, n)) { n } else { None }
}
public func addFalseToObject(obj: JsonNode, name: String): ?JsonNode {
    let n = createFalse()
    if (addItemToObject(obj, name, n)) { n } else { None }
}
public func addBoolToObject(obj: JsonNode, name: String, b: Bool): ?JsonNode {
    let n = createBool(b)
    if (addItemToObject(obj, name, n)) { n } else { None }
}
public func addNumberToObject(obj: JsonNode, name: String, number: Float64): ?JsonNode {
    let n = createNumber(number)
    if (addItemToObject(obj, name, n)) { n } else { None }
}
public func addStringToObject(obj: JsonNode, name: String, s: String): ?JsonNode {
    let n = createString(s)
    if (addItemToObject(obj, name, n)) { n } else { None }
}
public func addRawToObject(obj: JsonNode, name: String, raw: String): ?JsonNode {
    let n = createRaw(raw)
    if (addItemToObject(obj, name, n)) { n } else { None }
}
public func addObjectToObject(obj: JsonNode, name: String): ?JsonNode {
    let n = createObject()
    if (addItemToObject(obj, name, n)) { n } else { None }
}
public func addArrayToObject(obj: JsonNode, name: String): ?JsonNode {
    let n = createArray()
    if (addItemToObject(obj, name, n)) { n } else { None }
}

// SetNumberHelper (对应 cJSON_SetNumberHelper)
public func setNumberHelper(obj: JsonNode, number: Float64): Float64 {
    obj.valueNumber = number
    number
}

// SetValuestring (对应 cJSON_SetValuestring)
public func setValuestring(obj: JsonNode, value: String): String {
    obj.valueString = value
    value
}

// Minify (对应 cJSON_Minify) — 就地移除空白
public func minify(json: String): String {
    var result = StringBuilder()
    var inString = false
    var iter = json.runes()
    while (let Some(ch) <- iter.next()) {
        let c = ch
        if (inString) {
            result.append(c)
            if (c == r'\"') {
                // 检查转义
                // 简化处理: 引号闭合
                inString = false
            }
        } else {
            if (c == r'\"') {
                inString = true
                result.append(c)
            } else if (c != r' ' && c != r'\t' && c != r'\n' && c != r'\r') {
                result.append(c)
            }
        }
    }
    result.toString()
}
