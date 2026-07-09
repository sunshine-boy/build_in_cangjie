# cjson4cj 接口说明
版本 1.0.0

统一 package `cjson4cj`

## fuzz.cj

### 函数

- `fuzzOneInput(data: Array<UInt8>): Int64`
- `aflMain(args: Array<String>): Int64`
- `fuzzMain(args: Array<String>): Int64`

## memory.cj

### class MemHooks

- `mallocFn: ?((Int64) -> ?Any)`
- `freeFn: ?((?Any) -> Unit)`

### 函数

- `initHooks(hooks: ?MemHooks): Unit`
- `cjMalloc(size: Int64): ?Any { None }`
- `cjFree(obj: ?Any): Unit {}`
- `delete(node: ?JsonNode): Unit`
- `createNull(): JsonNode`
- `createTrue(): JsonNode`
- `createFalse(): JsonNode`
- `createBool(b: Bool): JsonNode`
- `createNumber(num: Float64): JsonNode`
- `createString(s: String): JsonNode`
- `createRaw(raw: String): JsonNode`
- `createArray(): JsonNode`
- `createObject(): JsonNode`
- `createStringReference(s: String): JsonNode`
- `createObjectReference(child: JsonNode): JsonNode`
- `createArrayReference(child: JsonNode): JsonNode`
- `createIntArray(numbers: Array<Int64>): JsonNode`
- `createFloatArray(numbers: Array<Float32>): JsonNode`
- `createDoubleArray(numbers: Array<Float64>): JsonNode`
- `createStringArray(strings: Array<String>): JsonNode`

### 常量

- `globalHooks: MemHooks = MemHooks()`

## operations.cj

### 函数

- `getArraySize(array: ?JsonNode): Int64`
- `getArrayItem(array: ?JsonNode, index: Int64): ?JsonNode`
- `getObjectItem(obj: ?JsonNode, key: String): ?JsonNode`
- `getObjectItemImpl(obj: ?JsonNode, key: String, caseSensitive: Bool): ?JsonNode`
- `getObjectItemCaseSensitive(obj: ?JsonNode, key: String): ?JsonNode`
- `getObjectItemCI(obj: ?JsonNode, key: String): ?JsonNode`
- `hasObjectItem(obj: ?JsonNode, key: String): Bool`
- `addItemToArray(array: JsonNode, item: JsonNode): Bool`
- `addItemToObject(obj: JsonNode, key: String, item: JsonNode): Bool`
- `addItemToObjectCS(obj: JsonNode, key: String, item: JsonNode): Bool`
- `addItemReferenceToArray(array: JsonNode, item: JsonNode): Bool`
- `addItemReferenceToObject(obj: JsonNode, key: String, item: JsonNode): Bool`
- `detachItemViaPointer(parent: ?JsonNode, item: JsonNode): ?JsonNode`
- `detachItemFromArray(array: ?JsonNode, which: Int64): ?JsonNode`
- `deleteItemFromArray(array: ?JsonNode, which: Int64): Unit`
- `detachItemFromObject(obj: ?JsonNode, key: String): ?JsonNode`
- `detachItemFromObjectCaseSensitive(obj: ?JsonNode, key: String): ?JsonNode`
- `deleteItemFromObject(obj: ?JsonNode, key: String): Unit`
- `deleteItemFromObjectCaseSensitive(obj: ?JsonNode, key: String): Unit`
- `insertItemInArray(array: ?JsonNode, which: Int64, newitem: JsonNode): Bool`
- `replaceItemViaPointer(parent: ?JsonNode, item: JsonNode, replacement: JsonNode): Bool`
- `replaceItemInArray(array: ?JsonNode, which: Int64, newitem: JsonNode): Bool`
- `replaceItemInObject(obj: ?JsonNode, key: String, newitem: JsonNode): Bool`
- `replaceItemInObjectCaseSensitive(obj: ?JsonNode, key: String, newitem: JsonNode): Bool`
- `duplicate(item: ?JsonNode, recurse: Bool): ?JsonNode`
- `compare(a: ?JsonNode, b: ?JsonNode, caseSensitive: Bool): Bool`
- `addNullToObject(obj: JsonNode, name: String): ?JsonNode`
- `addTrueToObject(obj: JsonNode, name: String): ?JsonNode`
- `addFalseToObject(obj: JsonNode, name: String): ?JsonNode`
- `addBoolToObject(obj: JsonNode, name: String, b: Bool): ?JsonNode`
- `addNumberToObject(obj: JsonNode, name: String, number: Float64): ?JsonNode`
- `addStringToObject(obj: JsonNode, name: String, s: String): ?JsonNode`
- `addRawToObject(obj: JsonNode, name: String, raw: String): ?JsonNode`
- `addObjectToObject(obj: JsonNode, name: String): ?JsonNode`
- `addArrayToObject(obj: JsonNode, name: String): ?JsonNode`
- `setNumberHelper(obj: JsonNode, number: Float64): Float64`
- `setValuestring(obj: JsonNode, value: String): String`
- `minify(json: String): String`

## parse.cj

### 函数

- `parseJson(value: String): ?JsonNode`
- `parseWithOpts(value: String, requireNullTerminated: Bool): ?JsonNode`
- `parseWithLength(value: String, bufferLength: Int64): ?JsonNode`
- `parseWithLengthOpts(value: String, bufferLength: Int64, requireNullTerminated: Bool): ?JsonNode`
- `getErrorPtr(): String`

## patch.cj

### 函数

- `generatePatches(from: ?JsonNode, to: ?JsonNode): ?JsonNode`
- `generatePatchesCaseSensitive(from: ?JsonNode, to: ?JsonNode): ?JsonNode`
- `addPatchToArray(array: JsonNode, operation: String, path: String, value: ?JsonNode): Unit`
- `applyPatches(obj: ?JsonNode, patches: ?JsonNode): Int64`
- `applyPatchesCaseSensitive(obj: ?JsonNode, patches: ?JsonNode): Int64`
- `mergePatch(target: ?JsonNode, patch: ?JsonNode): ?JsonNode`
- `mergePatchCaseSensitive(target: ?JsonNode, patch: ?JsonNode): ?JsonNode`
- `generateMergePatch(from: ?JsonNode, to: ?JsonNode): ?JsonNode`
- `generateMergePatchCaseSensitive(from: ?JsonNode, to: ?JsonNode): ?JsonNode`
- `sortObject(obj: ?JsonNode): Unit`
- `sortObjectCaseSensitive(obj: ?JsonNode): Unit`

## pointer.cj

### 函数

- `getPointer(obj: ?JsonNode, pointer: String): ?JsonNode`
- `getPointerCaseSensitive(obj: ?JsonNode, pointer: String): ?JsonNode`
- `findPointerFromObjectTo(obj: ?JsonNode, target: ?JsonNode): String`

## print.cj

### 函数

- `print(item: ?JsonNode): String`
- `printUnformatted(item: ?JsonNode): String`
- `printBuffered(item: ?JsonNode, prebuffer: Int64, fmt: Bool): String`
- `printPreallocated(item: JsonNode, buffer: String, length: Int64, format: Bool): Bool`

## types.cj

### enum JsonType

- `TInvalid`
- `TFalse`
- `TTrue`
- `TNull`
- `TNumber`
- `TString`
- `TArray`
- `TObject`
- `TRaw`
- `TReference`
- `==(rhs: JsonType): Bool`
- `!=(rhs: JsonType): Bool { !(this == rhs) }`

### class JsonNode

- `nodeType: JsonType`
- `valueString: String`
- `valueNumber: Float64`
- `key: String`
- `child: ?JsonNode`
- `next: ?JsonNode`
- `prev: ?JsonNode`
- `isReference: Bool`

- `valueInt(): Int64`
- `==(rhs: JsonNode): Bool { true }`
- `!=(rhs: JsonNode): Bool { false }`

- `toLower(s: String): String`
- `version(): String`
- `isInvalid(node: ?JsonNode): Bool`
- `isFalse(node: ?JsonNode): Bool`
- `isTrue(node: ?JsonNode): Bool`
- `isBool(node: ?JsonNode): Bool`
- `isNull(node: ?JsonNode): Bool`
- `isNumber(node: ?JsonNode): Bool`
- `isString(node: ?JsonNode): Bool`
- `isArray(node: ?JsonNode): Bool`
- `isObject(node: ?JsonNode): Bool`
- `isRaw(node: ?JsonNode): Bool`
- `getStringValue(node: ?JsonNode): ?String`
- `getNumberValue(node: ?JsonNode): Float64`

### 常量

- `globalErrorPtr: String = ""`
- `NESTING_LIMIT: Int64 = 1000`
- `CIRCULAR_LIMIT: Int64 = 10000`
- `VERSION_MAJOR: Int64 = 1`
- `VERSION_MINOR: Int64 = 7`
- `VERSION_PATCH: Int64 = 19`
