package mustache4cj_demo

import std.collection.ArrayList
import mustache4cj_parser.parser.{MustacheParser, Token, TagType}
import mustache4cj_core.core.{Mustache, DataMap}

func escapeStr(s: String): String {
    if (s.size > 30) { strFirstN(s, 27) + "..." }
    else { s }
}

func strFirstN(s: String, n: Int64): String {
    var result = ""
    var i: Int64 = 0
    for (r in s.runes()) {
        if (i >= n) { break }
        result = result + String(r)
        i++
    }
    result
}

func runTests(): Int64 {
    var passed: Int64 = 0
    var failed: Int64 = 0
    
    println("================================================")
    println("  Mustache4cj v1.0 — 规范测试验证")
    println("================================================")
    println("")
    
    // === 插值测试 ===
    println("--- interpolation ---")
    
    // 测试1: 简单变量
    let d1 = DataMap()
    d1.add("name", "World")
    let m1 = Mustache()
    let r1 = m1.render("Hello {{name}}!", d1)
    if (r1 == "Hello World!") { passed++; println("  ✅ 简单变量") }
    else { failed++; println("  ❌ 简单变量: got " + escapeStr(r1)) }
    
    // 测试2: HTML转义
    let d2 = DataMap()
    d2.add("html", "<b>bold</b>")
    let r2 = Mustache().render("{{html}}", d2)
    if (r2 == "&lt;b&gt;bold&lt;/b&gt;") { passed++; println("  ✅ HTML转义") }
    else { failed++; println("  ❌ HTML转义: got " + escapeStr(r2)) }
    
    // 测试3: 不转义 {{{}}}
    let r3 = Mustache().render("{{{html}}}", d2)
    if (r3 == "<b>bold</b>") { passed++; println("  ✅ 不转义 {{{}}}") }
    else { failed++; println("  ❌ 不转义 {{{}}}: got " + escapeStr(r3)) }
    
    // 测试4: 不转义 {{&}}
    let r4 = Mustache().render("{{&html}}", d2)
    if (r4 == "<b>bold</b>") { passed++; println("  ✅ 不转义 {{&}}") }
    else { failed++; println("  ❌ 不转义 {{&}}: got " + escapeStr(r4)) }
    
    // 测试5: 不存在的变量
    let d5 = DataMap()
    let r5 = Mustache().render("Hello {{name}}!", d5)
    if (r5 == "Hello !") { passed++; println("  ✅ 不存在的变量") }
    else { failed++; println("  ❌ 不存在的变量: got " + escapeStr(r5)) }
    
    // 测试6: 数字值
    let d6 = DataMap()
    d6.add("count", 42)
    let r6 = Mustache().render("Count: {{count}}", d6)
    if (r6 == "Count: 42") { passed++; println("  ✅ 数字值") }
    else { failed++; println("  ❌ 数字值: got " + escapeStr(r6)) }
    
    // === 节测试 ===
    println("--- sections ---")
    
    // 测试7: 真值节
    let d7 = DataMap()
    d7.add("show", true)
    let r7 = Mustache().render("{{#show}}shown{{/show}}", d7)
    if (r7 == "shown") { passed++; println("  ✅ 真值节") }
    else { failed++; println("  ❌ 真值节: got " + escapeStr(r7)) }
    
    // 测试8: 假值节
    let d8 = DataMap()
    d8.add("show", false)
    let r8 = Mustache().render("{{#show}}shown{{/show}}", d8)
    if (r8 == "") { passed++; println("  ✅ 假值节") }
    else { failed++; println("  ❌ 假值节: got " + escapeStr(r8)) }
    
    // 测试9: 空数组节
    let d9 = DataMap()
    let emptyArr = ArrayList<Any>()
    d9.add("items", emptyArr)
    let r9 = Mustache().render("{{#items}}item{{/items}}", d9)
    if (r9 == "") { passed++; println("  ✅ 空数组节") }
    else { failed++; println("  ❌ 空数组节: got " + escapeStr(r9)) }
    
    // 测试10: 数组迭代
    let d10 = DataMap()
    let items = ArrayList<Any>()
    items.add("a"); items.add("b"); items.add("c")
    d10.add("items", items)
    let r10 = Mustache().render("{{#items}}{{.}}{{/items}}", d10)
    if (r10 == "abc") { passed++; println("  ✅ 数组迭代") }
    else { failed++; println("  ❌ 数组迭代: got " + escapeStr(r10)) }
    
    // === 反转节测试 ===
    println("--- inverted ---")
    
    let d11 = DataMap()
    d11.add("show", false)
    let r11 = Mustache().render("{{^show}}hidden{{/show}}", d11)
    if (r11 == "hidden") { passed++; println("  ✅ 反转节-假值") }
    else { failed++; println("  ❌ 反转节: got " + escapeStr(r11)) }
    
    let d12 = DataMap()
    d12.add("show", true)
    let r12 = Mustache().render("{{^show}}hidden{{/show}}", d12)
    if (r12 == "") { passed++; println("  ✅ 反转节-真值") }
    else { failed++; println("  ❌ 反转节-真值: got " + escapeStr(r12)) }
    
    let d13 = DataMap()
    d13.add("items", ArrayList<Any>())
    let r13 = Mustache().render("{{^items}}empty{{/items}}", d13)
    if (r13 == "empty") { passed++; println("  ✅ 反转节-空数组") }
    else { failed++; println("  ❌ 反转节-空数组: got " + escapeStr(r13)) }
    
    // === 注释测试 ===
    println("--- comments ---")
    
    let d14 = DataMap()
    let r14 = Mustache().render("Hello{{! comment }}World", d14)
    if (r14 == "HelloWorld") { passed++; println("  ✅ 注释") }
    else { failed++; println("  ❌ 注释: got " + escapeStr(r14)) }
    
    // === 复杂HTML转义 ===
    println("--- special chars ---")
    
    let d15 = DataMap()
    d15.add("value", "\"&<>'")
    let r15 = Mustache().render("{{value}}", d15)
    if (r15 == "&quot;&amp;&lt;&gt;&#39;") { passed++; println("  ✅ 特殊字符转义") }
    else { failed++; println("  ❌ 特殊字符: got " + escapeStr(r15)) }
    
    // === 部分模板 ===
    println("--- partials ---")
    
    let d16 = DataMap()
    let mustache = Mustache()
    mustache.registerPartial("footer", " - Footer")
    let r16 = mustache.render("Content{{>footer}}", d16)
    if (r16 == "Content - Footer") { passed++; println("  ✅ 部分模板") }
    else { failed++; println("  ❌ 部分模板: got " + escapeStr(r16)) }
    
    // === 解析器测试 ===
    println("--- parser ---")
    
    let p = MustacheParser()
    let ptokens = p.parse("Hello {{name}}! {{!comment}}")
    var hasText = false
    var hasVar = false
    var hasComment = false
    if (ptokens.size > 0) { match (ptokens[0].tagType) { case TagType.Text => hasText = true; case _ => () } }
    if (ptokens.size > 1) { match (ptokens[1].tagType) { case TagType.Variable => hasVar = true; case _ => () } }
    if (ptokens.size > 2) { match (ptokens[2].tagType) { case TagType.Comment => hasComment = true; case _ => () } }
    if (hasText && hasVar && hasComment) { passed++; println("  ✅ 解析器多标签") }
    else { failed++; println("  ❌ 解析器: tokens=" + ptokens.size.toString()) }
    
    println("")
    println("================================================")
    println("  结果: $passed passed, $failed failed")
    if (failed == 0) { println("  G2: ✅ 功能验证通过") }
    else { println("  G2: ❌ 有测试未通过") }
    println("================================================")
    
    failed
}

main() {
    runTests()
}
