// cjson4cj-utils: JSON Patch (RFC 6902) & MergePatch (RFC 7396) & Sort
// 上游对应: cJSON_Utils.c
//   cJSONUtils_GeneratePatches, cJSONUtils_GeneratePatchesCaseSensitive,
//   cJSONUtils_AddPatchToArray, cJSONUtils_ApplyPatches, cJSONUtils_ApplyPatchesCaseSensitive,
//   cJSONUtils_MergePatch, cJSONUtils_MergePatchCaseSensitive,
//   cJSONUtils_GenerateMergePatch, cJSONUtils_GenerateMergePatchCaseSensitive,
//   cJSONUtils_SortObject, cJSONUtils_SortObjectCaseSensitive

package cjson4cj_utils

import cjson4cj_core.*
import std.collection.ArrayList

// 本地 rune→Int64 (core 包 runeToInt 非 public, 此处重定义)
func localRuneToInt(r: Rune): Int64 {
    match (r as Int64) { case Some(v) => v; case None => 0 }
}

// 手动整数解析 (避免 Int64.parse 在包内被遮蔽)
func parseIntStr(s: String): ?Int64 {
    let arr = s.toRuneArray()
    var i: Int64 = 0
    let n: Int64 = arr.size
    var sign: Int64 = 1
    var v: Int64 = 0
    var hasDigit = false
    if (n > 0 && arr[0] == r'-') { sign = -1; i = 1 }
    while (i < n) {
        if (arr[i] >= r'0' && arr[i] <= r'9') {
            v = v * 10 + (localRuneToInt(arr[i]) - localRuneToInt(r'0'))
            hasDigit = true
        } else { return None }
        i++
    }
    if (hasDigit) { Some(sign * v) } else { None }
}

// 生成补丁数组 (对应 cJSONUtils_GeneratePatches, 大小写不敏感)
public func generatePatches(from: ?JsonNode, to: ?JsonNode): ?JsonNode {
    generatePatchesCaseSensitive(from, to)
}

// 大小写敏感生成补丁 (对应 cJSONUtils_GeneratePatchesCaseSensitive)
public func generatePatchesCaseSensitive(from: ?JsonNode, to: ?JsonNode): ?JsonNode {
    let patches = createArray()
    diffPatches("", from, to, patches, true)
    patches
}

// 递归 diff (上游 compare_json 逻辑) — 嵌套 match 替代元组 match
func diffPatches(path: String, from: ?JsonNode, to: ?JsonNode, patches: JsonNode, caseSensitive: Bool): Unit {
    match (from) {
        case None => match (to) {
            case None => return
            case Some(t) =>
                let op = createObject()
                let _ = addStringToObject(op, "op", "add")
                let _ = addStringToObject(op, "path", path)
                let dv = duplicate(t, true)
                match (dv) { case Some(v) => let _ = addItemToObject(op, "value", v); case None => () }
                let _ = addItemToArray(patches, op)
        }
        case Some(f) => match (to) {
            case None =>
                let op = createObject()
                let _ = addStringToObject(op, "op", "remove")
                let _ = addStringToObject(op, "path", path)
                let _ = addItemToArray(patches, op)
            case Some(t) =>
                if (f.nodeType != t.nodeType) {
                    let op = createObject()
                    let _ = addStringToObject(op, "op", "replace")
                    let _ = addStringToObject(op, "path", path)
                    let dv2 = duplicate(t, true)
                    match (dv2) { case Some(v) => let _ = addItemToObject(op, "value", v); case None => () }
                    let _ = addItemToArray(patches, op)
                    return
                }
                match (f.nodeType) {
                    case TNumber | TString | TRaw | TTrue | TFalse | TNull =>
                        if (!compare(f, t, caseSensitive)) {
                            let op = createObject()
                            let _ = addStringToObject(op, "op", "replace")
                            let _ = addStringToObject(op, "path", path)
                            let dv3 = duplicate(t, true)
                            match (dv3) { case Some(v) => let _ = addItemToObject(op, "value", v); case None => () }
                            let _ = addItemToArray(patches, op)
                        }
                    case TArray =>
                        let fa = getArraySize(f)
                        let ta = getArraySize(t)
                        var i: Int64 = 0
                        while (i < ta) {
                            if (i < fa) {
                                diffPatches("${path}/${i}", getArrayItem(f, i), getArrayItem(t, i), patches, caseSensitive)
                            } else {
                                let op = createObject()
                                let _ = addStringToObject(op, "op", "add")
                                let _ = addStringToObject(op, "path", "${path}/${i}")
                                let dv4 = duplicate(getArrayItem(t, i), true)
                                match (dv4) { case Some(v) => let _ = addItemToObject(op, "value", v); case None => () }
                                let _ = addItemToArray(patches, op)
                            }
                            i++
                        }
                        var ta2 = ta
                        while (fa > ta2) {
                            let op = createObject()
                            let _ = addStringToObject(op, "op", "remove")
                            let _ = addStringToObject(op, "path", "${path}/${ta2 - 1}")
                            let _ = addItemToArray(patches, op)
                            ta2--
                        }
                    case TObject =>
                        var cur = f.child
                        while (let Some(c) <- cur) {
                            let seg = escapePointerSeg(c.key)
                            let tv = getObjectItemCaseSensitive(t, c.key)
                            match (tv) {
                                case None =>
                                    let op = createObject()
                                    let _ = addStringToObject(op, "op", "remove")
                                    let _ = addStringToObject(op, "path", "${path}/${seg}")
                                    let _ = addItemToArray(patches, op)
                                case Some(tvNode) =>
                                    diffPatches("${path}/${seg}", c, tvNode, patches, caseSensitive)
                            }
                            cur = c.next
                        }
                        var cur2 = t.child
                        while (let Some(c) <- cur2) {
                            match (getObjectItemCaseSensitive(f, c.key)) {
                                case None =>
                                    let seg = escapePointerSeg(c.key)
                                    let op = createObject()
                                    let _ = addStringToObject(op, "op", "add")
                                    let _ = addStringToObject(op, "path", "${path}/${seg}")
                                    let dv5 = duplicate(c, true)
                                    match (dv5) { case Some(v) => let _ = addItemToObject(op, "value", v); case None => () }
                                    let _ = addItemToArray(patches, op)
                                case Some(_) => ()
                            }
                            cur2 = c.next
                        }
                    case _ => return
                }
        }
    }
}

// 添加单个补丁 (对应 cJSONUtils_AddPatchToArray)
public func addPatchToArray(array: JsonNode, operation: String, path: String, value: ?JsonNode): Unit {
    let op = createObject()
    let _ = addStringToObject(op, "op", operation)
    let _ = addStringToObject(op, "path", path)
    if (let Some(v) <- value) {
        let _ = addItemToObject(op, "value", v)
    }
    let _ = addItemToArray(array, op)
}

// 应用补丁 (对应 cJSONUtils_ApplyPatches, 大小写不敏感)
public func applyPatches(obj: ?JsonNode, patches: ?JsonNode): Int64 {
    applyPatchesCaseSensitive(obj, patches)
}

// 大小写敏感应用补丁 (对应 cJSONUtils_ApplyPatchesCaseSensitive)
public func applyPatchesCaseSensitive(obj: ?JsonNode, patches: ?JsonNode): Int64 {
    if (let Some(p) <- patches) {
        if (p.nodeType != TArray) { return -1 }
        var cur = p.child
        while (let Some(opNode) <- cur) {
            let opV = getObjectItemCaseSensitive(opNode, "op")
            let pathV = getObjectItemCaseSensitive(opNode, "path")
            let valueV = getObjectItemCaseSensitive(opNode, "value")
            var op: String = ""
            var path: String = ""
            if (let Some(o) <- opV) { op = o.valueString }
            if (let Some(pth) <- pathV) { path = pth.valueString }
            if (!applyOnePatch(obj, op, path, valueV)) { return -1 }
            cur = opNode.next
        }
        0
    } else { -1 }
}

// 应用单个补丁
func applyOnePatch(obj: ?JsonNode, op: String, path: String, value: ?JsonNode): Bool {
    match (obj) { case None => return false; case _ => () }
    // 拆分 path 为父路径 + 末段
    let ls = path.lastIndexOf("/")
    let lastSlash = match (ls) { case Some(v) => v; case None => return false }
    if (lastSlash < 0) { return false }
    let parentPath = path[0..lastSlash]
    let seg = path[lastSlash + 1..]
    let parent = getPointerCaseSensitive(obj, parentPath)
    let p = match (parent) { case Some(pp) => pp; case None => return false }
    if (p.nodeType == TArray) {
        let idxV = parseIntStr(unescapePointerSeg(seg))
        match (idxV) {
            case Some(idx) =>
                match (op) {
                    case "add" =>
                        if (let Some(v) <- value) { return insertItemInArray(p, idx, v) }
                    case "remove" => deleteItemFromArray(p, idx); return true
                    case "replace" =>
                        if (let Some(v) <- value) { return replaceItemInArray(p, idx, v) }
                    case _ => return false
                }
            case None => return false
        }
    } else if (p.nodeType == TObject) {
        let key = unescapePointerSeg(seg)
        match (op) {
            case "add" | "replace" =>
                if (let Some(v) <- value) {
                    deleteItemFromObjectCaseSensitive(p, key)
                    return addItemToObject(p, key, v)
                }
            case "remove" => deleteItemFromObjectCaseSensitive(p, key); return true
            case _ => return false
        }
    }
    false
}

// 反转义路径段 (~0 → ~, ~1 → /)
func unescapePointerSeg(seg: String): String {
    var sb = StringBuilder()
    var i = 0
    let arr = seg.toRuneArray()
    while (i < arr.size) {
        if (arr[i] == r'~' && i + 1 < arr.size) {
            if (arr[i + 1] == r'0') { sb.append(r'~'); i += 2; continue }
            if (arr[i + 1] == r'1') { sb.append(r'/'); i += 2; continue }
        }
        sb.append(arr[i])
        i++
    }
    sb.toString()
}

// MergePatch (RFC 7396, 对应 cJSONUtils_MergePatch, 大小写不敏感)
public func mergePatch(target: ?JsonNode, patch: ?JsonNode): ?JsonNode {
    mergePatchCaseSensitive(target, patch)
}

// 大小写敏感 MergePatch (对应 cJSONUtils_MergePatchCaseSensitive)
public func mergePatchCaseSensitive(target: ?JsonNode, patch: ?JsonNode): ?JsonNode {
    if (let Some(p) <- patch) {
        if (p.nodeType != TObject) {
            // 非 object patch → 直接替换为 patch
            return duplicate(p, true)
        }
        // patch 是 object
        let result = createObject()
        if (let Some(t) <- target) {
            if (t.nodeType == TObject) {
                // 复制 target 键
                var cur = t.child
                while (let Some(c) <- cur) {
                    let pv = getObjectItemCaseSensitive(p, c.key)
                    match (pv) {
                        case None =>
                            // patch 中无此键 → 保留
                            let dc = duplicate(c, true); match (dc) { case Some(v) => let _ = addItemToObject(result, c.key, v); case None => () }
                        case Some(pvNode) =>
                            // patch 中有此键
                            if (pvNode.nodeType == TNull) {
                                // patch 中为 null → 删除 (不加入 result)
                                ()
                            } else {
                                // 递归 merge
                                let merged = mergePatchCaseSensitive(c, pvNode)
                                match (merged) {
                                    case Some(m) => let _ = addItemToObject(result, c.key, m)
                                    case None => ()
                                }
                            }
                    }
                    cur = c.next
                }
            }
        }
        // 遍历 patch 键 (target 中无的, 非 null 的)
        var cur2 = p.child
        while (let Some(c) <- cur2) {
            if (c.nodeType != TNull) {
                match (getObjectItemCaseSensitive(result, c.key)) {
                    case None => let dc = duplicate(c, true); match (dc) { case Some(v) => let _ = addItemToObject(result, c.key, v); case None => () }
                    case Some(_) => ()
                }
            }
            cur2 = c.next
        }
        result
    } else { target }
}

// 生成 MergePatch (对应 cJSONUtils_GenerateMergePatch, 大小写不敏感)
public func generateMergePatch(from: ?JsonNode, to: ?JsonNode): ?JsonNode {
    generateMergePatchCaseSensitive(from, to)
}

// 大小写敏感生成 MergePatch (对应 cJSONUtils_GenerateMergePatchCaseSensitive)
public func generateMergePatchCaseSensitive(from: ?JsonNode, to: ?JsonNode): ?JsonNode {
    if (let Some(t) <- to) {
        if (t.nodeType != TObject) {
            return duplicate(t, true)
        }
        let result = createObject()
        // to 中有而 from 中无/不同的 → 加入
        if (let Some(f) <- from) {
            if (f.nodeType == TObject) {
                var cur = t.child
                while (let Some(c) <- cur) {
                    let fv = getObjectItemCaseSensitive(f, c.key)
                    match (fv) {
                        case None =>
                            // from 无此键 → 加入 to 的值
                            let dc = duplicate(c, true); match (dc) { case Some(v) => let _ = addItemToObject(result, c.key, v); case None => () }
                        case Some(fvNode) =>
                            if (!compare(fvNode, c, true)) {
                                if (c.nodeType == TObject) {
                                    let sub = generateMergePatchCaseSensitive(fvNode, c)
                                    match (sub) {
                                        case Some(s) => let _ = addItemToObject(result, c.key, s)
                                        case None => ()
                                    }
                                } else {
                                    let dc = duplicate(c, true); match (dc) { case Some(v) => let _ = addItemToObject(result, c.key, v); case None => () }
                                }
                            }
                    }
                    cur = c.next
                }
                // from 有而 to 无 → null (删除)
                var cur2 = f.child
                while (let Some(c) <- cur2) {
                    match (getObjectItemCaseSensitive(t, c.key)) {
                        case None => let cn = createNull(); let _ = addItemToObject(result, c.key, cn)
                        case Some(_) => ()
                    }
                    cur2 = c.next
                }
                return result
            }
        }
        // from 不是 object 或 None → 整个 to
        return duplicate(t, true)
    } else { None }
}

// 排序对象键 (对应 cJSONUtils_SortObject, 大小写不敏感)
public func sortObject(obj: ?JsonNode): Unit {
    sortObjectCaseSensitive(obj)
}

// 大小写敏感排序 (对应 cJSONUtils_SortObjectCaseSensitive)
public func sortObjectCaseSensitive(obj: ?JsonNode): Unit {
    if (let Some(o) <- obj) {
        if (o.nodeType != TObject) { return }
        // 收集子节点到数组
        var items = ArrayList<JsonNode>()
        var cur = o.child
        while (let Some(c) <- cur) {
            items.add(c)
            cur = c.next
        }
        // 按键排序 (冒泡, 仓颉标准库 sort 需 Comparable)
        for (i in 0..items.size) {
            for (j in 0..items.size - 1 - i) {
                if (items[j].key > items[j + 1].key) {
                    let tmp = items[j]
                    items[j] = items[j + 1]
                    items[j + 1] = tmp
                }
            }
        }
        // 重建链表
        o.child = None
        for (k in 0..items.size) {
            items[k].prev = None
            items[k].next = None
            if (k > 0) {
                items[k - 1].next = items[k]
                items[k].prev = items[k - 1]
            } else {
                o.child = items[k]
            }
        }
        // 递归排序子对象
        for (k in 0..items.size) {
            sortObjectCaseSensitive(items[k])
        }
    }
}
