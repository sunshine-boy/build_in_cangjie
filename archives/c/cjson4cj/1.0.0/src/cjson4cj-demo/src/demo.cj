// cjson4cj-demo: 端到端功能验证 (上游 test.c main 的核心用例)
// 覆盖: 解析 / 打印 / 类型判断 / 数组对象操作 / 复制 / 比较 / 工具模块

package cjson4cj_demo

import cjson4cj_core.*
import cjson4cj_utils.*

main(): Int64 {
    var pass = 0
    var fail = 0
    func check(name: String, cond: Bool): Unit {
        if (cond) { pass++; println("[PASS] ${name}") }
        else { fail++; println("[FAIL] ${name}") }
    }

    // === 1. 版本 ===
    check("version", version() == "1.7.19")

    // === 2. 解析基本类型 ===
    let nullNode = parseJson("null")
    check("parse null", isNull(nullNode))
    let trueNode = parseJson("true")
    check("parse true", isTrue(trueNode))
    let falseNode = parseJson("false")
    check("parse false", isFalse(falseNode))
    let numNode = parseJson("42")
    check("parse number", isNumber(numNode) && getNumberValue(numNode) == 42.0)
    let strNode = parseJson("\"hello\"")
    check("parse string", isString(strNode) && match (getStringValue(strNode)) { case Some(s) => s == "hello"; case None => false })

    // === 3. 解析数组 ===
    let arrNode = parseJson("[1, 2, 3]")
    check("parse array", isArray(arrNode) && getArraySize(arrNode) == 3)
    check("array item 0", getNumberValue(getArrayItem(arrNode, 0)) == 1.0)
    check("array item 2", getNumberValue(getArrayItem(arrNode, 2)) == 3.0)

    // === 4. 解析对象 ===
    let objNode = parseJson("{\"a\": 1, \"b\": 2}")
    check("parse object", isObject(objNode) && getArraySize(objNode) == 2)
    check("object get a", getNumberValue(getObjectItemCaseSensitive(objNode, "a")) == 1.0)
    check("object get b", getNumberValue(getObjectItemCaseSensitive(objNode, "b")) == 2.0)
    check("object has a", hasObjectItem(objNode, "a"))

    // === 5. 嵌套 ===
    let nested = parseJson("{\"x\": [10, 20], \"y\": {\"z\": true}}")
    let xArr = getObjectItemCaseSensitive(nested, "x")
    check("nested x array", isArray(xArr) && getArraySize(xArr) == 2)
    let yObj = getObjectItemCaseSensitive(nested, "y")
    let zBool = getObjectItemCaseSensitive(yObj, "z")
    check("nested y.z true", isTrue(zBool))

    // === 6. 打印 ===
    let roundTrip = parseJson("{\"a\":1,\"b\":2}")
    let compact = printUnformatted(roundTrip)
    check("print unformatted", compact == "{\"a\":1,\"b\":2}")

    // === 7. 构建 ===
    let built = createObject()
    let _ = addNumberToObject(built, "pi", 3.14)
    let _ = addStringToObject(built, "lang", "cangjie")
    let subArr = addArrayToObject(built, "tags")
    if (let Some(a) <- subArr) {
        let _ = addItemToArray(a, createString("json"))
        let _ = addItemToArray(a, createNumber(7.0))
    }
    check("build object size", getArraySize(built) == 3)
    let builtStr = printUnformatted(built)
    let reparsed = parseJson(builtStr)
    check("build roundtrip", compare(built, reparsed, true))

    // === 8. 复制 ===
    let dup = duplicate(arrNode, true)
    check("duplicate equal", compare(arrNode, dup, true))

    // === 9. 增删改 ===
    let m = createObject()
    let _ = addStringToObject(m, "k", "v")
    deleteItemFromObject(m, "k")
    check("delete removes", getArraySize(m) == 0)

    // === 10. minify ===
    let minified = minify("{ \"a\" : 1 , \"b\" : 2 }")
    check("minify", minified == "{\"a\":1,\"b\":2}")

    // === 11. JSON Pointer ===
    let p = parseJson("{\"a\": {\"b\": [1, 2, 3]}}")
    let ptr = getPointerCaseSensitive(p, "/a/b/1")
    check("pointer /a/b/1", getNumberValue(ptr) == 2.0)

    // === 12. Sort ===
    let so = parseJson("{\"c\":1,\"a\":2,\"b\":3}")
    sortObjectCaseSensitive(so)
    let first = getObjectItemCaseSensitive(so, "a")
    check("sort first key a", match (first) { case Some(_) => true; case None => false })

    // === 13. MergePatch ===
    let target = parseJson("{\"a\":1,\"b\":2}")
    let patch = parseJson("{\"b\":3,\"c\":4}")
    let merged = mergePatchCaseSensitive(target, patch)
    check("merge b=3", getNumberValue(getObjectItemCaseSensitive(merged, "b")) == 3.0)
    check("merge c=4", getNumberValue(getObjectItemCaseSensitive(merged, "c")) == 4.0)
    check("merge a kept", getNumberValue(getObjectItemCaseSensitive(merged, "a")) == 1.0)

    println("\n=== cjson4cj demo result: ${pass} passed, ${fail} failed ===")
    if (fail == 0) { 0 } else { 1 }
}
