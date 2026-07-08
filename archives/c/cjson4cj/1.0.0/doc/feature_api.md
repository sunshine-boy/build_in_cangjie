# cjson4cj 接口说明

统一 `package cjson4cj`, 引用方式 `import cjson4cj.*`

## 类型系统

### enum JsonType
JSON 节点类型枚举: `TInvalid` / `TFalse` / `TTrue` / `TNull` / `TNumber` / `TString` / `TArray` / `TObject` / `TRaw` / `TReference`

### class JsonNode
JSON 节点, 双向链表结构:
- `nodeType: JsonType`, `valuestring: String`, `valueint: Int64`, `valuedouble: Float64`
- `child` / `next` / `prev` 链表指针
- `string: String` (对象键名)

### 类型判断函数
- `isInvalid(node: ?JsonNode): Bool` / `isFalse` / `isTrue` / `isNull` / `isNumber` / `isString` / `isArray` / `isObject` / `isRaw` / `isReference`

### 取值函数
- `getNumberValue(node: ?JsonNode): Float64`
- `getStringValue(node: ?JsonNode): ?String`
- `getArraySize(array: ?JsonNode): Int64`
- `getArrayItem(array: ?JsonNode, index: Int64): ?JsonNode`
- `getObjectItem(obj: ?JsonNode, key: String): ?JsonNode`
- `getObjectItemCaseSensitive(obj: ?JsonNode, key: String): ?JsonNode`
- `hasObjectItem(obj: ?JsonNode, key: String): Bool`

## 解析器

- `parseJson(value: String): ?JsonNode` — 解析 JSON 字符串 (cJSON_Parse)
- `parseJsonWithOpts(value: String, returnParseEnd: Bool, requireNullTerminated: Bool): ?JsonNode`
- `parseJsonWithLength(length: Int64, value: String): ?JsonNode`
- `parseJsonWithLengthOpts(length: Int64, value: String, returnParseEnd: Bool, requireNullTerminated: Bool): ?JsonNode`

## 打印器

- `printJson(item: ?JsonNode): ?String` — 格式化打印
- `printUnformatted(item: ?JsonNode): ?String` — 无格式打印
- `printBuffered(item: ?JsonNode, prebuffer: Int64, fmt: Bool): ?String`
- `printPreallocated(item: ?JsonNode, buffer: String, length: Int64, fmt: Bool): Bool`

## 节点创建

- `createNull(): ?JsonNode` / `createTrue` / `createFalse` / `createBool(value: Bool)`
- `createNumber(num: Float64): ?JsonNode`
- `createString(str: String): ?JsonNode`
- `createRaw(raw: String): ?JsonNode`
- `createArray(): ?JsonNode` / `createObject(): ?JsonNode`
- `createStringReference(str: String): ?JsonNode`
- `createObjectReference(child: JsonNode): ?JsonNode`
- `createArrayReference(child: JsonNode): ?JsonNode`
- `createIntArray/ FloatArray/ DoubleArray/ StringArray(numbers: Array<...>): ?JsonNode`

## 内存管理

- `deleteJson(item: ?JsonNode): Unit`
- `deleteItemFromArray(arr: ?JsonNode, index: Int64): Unit`
- `deleteItemFromObject(obj: ?JsonNode, key: String): Unit`

## 链表操作

- `addItemToArray(arr: ?JsonNode, item: ?JsonNode): Bool`
- `addItemToObject(obj: ?JsonNode, key: String, item: ?JsonNode): Bool`
- `detachItemFromArray(arr: ?JsonNode, index: Int64): ?JsonNode`
- `insertItemInArray(arr: ?JsonNode, index: Int64, item: ?JsonNode): Bool`
- `replaceItemInArray(arr: ?JsonNode, index: Int64, newItem: ?JsonNode): Bool`
- `replaceItemInObject(obj: ?JsonNode, key: String, newItem: ?JsonNode): Bool`
- `duplicate(item: ?JsonNode, recurse: Bool): ?JsonNode`
- `compare(a: ?JsonNode, b: ?JsonNode, caseSensitive: Bool): Bool`

## JSON Pointer (RFC 6901)

- `getPointer(obj: ?JsonNode, pointer: String): ?JsonNode`
- `getPointerCaseSensitive(obj: ?JsonNode, pointer: String): ?JsonNode`
- `findPointerFromObjectTo(obj: ?JsonNode, target: ?JsonNode): ?String`

## JSON Patch (RFC 6902)

- `generatePatches(from: ?JsonNode, to: ?JsonNode): ?JsonNode`
- `applyPatches(obj: ?JsonNode, patches: ?JsonNode): ?JsonNode`

## MergePatch (RFC 7396)

- `mergePatch(obj: ?JsonNode, patch: ?JsonNode): ?JsonNode`
- `generateMergePatch(from: ?JsonNode, to: ?JsonNode): ?String`

## Sort

- `sortObject(obj: ?JsonNode): Unit`
- `sortObjectCaseSensitive(obj: ?JsonNode): Unit`

## 版本

- `version(): String` — 返回 "1.7.19"

## 模糊测试

- `llvmFuzzerTestOneInput(data: Array<Byte>, size: Int64): Int64`
- `aflMain(): Int64`
- `fuzzMain(): Int64`
