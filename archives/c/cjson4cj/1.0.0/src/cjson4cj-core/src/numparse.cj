// cjson4cj-core: 数字字符串解析 (独立文件, 手动转换避免 Float64.parse 遮蔽问题)
package cjson4cj_core

// 解析数字字符串为 JsonNode (对应 parse_number 的数值转换部分)
// 手动实现浮点解析, 避开 Float64.parse 在包内被遮蔽的编译问题
func parseNumStr(numStr: String): ?JsonNode {
    let arr = numStr.toRuneArray()
    var i: Int64 = 0
    var n: Int64 = arr.size
    var sign: Float64 = 1.0
    if (n > 0 && arr[0] == r'-') { sign = -1.0; i = 1 }
    var intPart: Float64 = 0.0
    // 整数部分
    while (i < n && arr[i] >= r'0' && arr[i] <= r'9') {
        intPart = intPart * 10.0 + Float64(runeToInt(arr[i]) - runeToInt(r'0'))
        i++
    }
    var frac: Float64 = 0.0
    if (i < n && arr[i] == r'.') {
        i++
        var scale: Float64 = 0.1
        while (i < n && arr[i] >= r'0' && arr[i] <= r'9') {
            frac += Float64(runeToInt(arr[i]) - runeToInt(r'0')) * scale
            scale *= 0.1
            i++
        }
    }
    var expSign: Float64 = 1.0
    var expVal: Int64 = 0
    if (i < n && (arr[i] == r'e' || arr[i] == r'E')) {
        i++
        if (i < n && arr[i] == r'+') { i++ }
        else if (i < n && arr[i] == r'-') { expSign = -1.0; i++ }
        while (i < n && arr[i] >= r'0' && arr[i] <= r'9') {
            expVal = expVal * 10 + (runeToInt(arr[i]) - runeToInt(r'0'))
            i++
        }
    }
    var value = sign * (intPart + frac)
    if (expVal > 0) {
        var base: Float64 = 10.0
        var e: Int64 = expVal
        while (e > 0) {
            if (e % 2 == 1) { value *= base }
            base *= base
            e = e / 2
        }
        if (expSign < 0.0) { value = 1.0 / value }
    }
    let node = JsonNode()
    node.nodeType = TNumber
    node.valueNumber = value
    node
}
