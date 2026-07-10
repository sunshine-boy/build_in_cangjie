// UTF8.cj — 自动翻译
// 源: org.bouncycastle.util.encoders.UTF8
// 模块: bouncycastle::util::encoders

class UTF8 {

    static public func fill(table: Array<Int8>, first: Int64, last: Int64, b: Int8) {
    for (i in 0..= last) {
        table[i] = b
    }
    }

    static public func transcodeToUTF16(utf8: Array<Int8>, utf16: Array<Rune>): Int64 {
    return transcodeToUTF16(utf8, 0, utf8.size, utf16)
    }

}