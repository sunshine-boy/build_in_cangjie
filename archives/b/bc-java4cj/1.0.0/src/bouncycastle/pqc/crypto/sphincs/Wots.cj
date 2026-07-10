// Wots.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sphincs.Wots
// 模块: bouncycastle::pqc::crypto::sphincs

class Wots {

    static public func clear(bytes: Array<Int8>, offSet: Int64, length: Int64) {
    var i = 0
    while (i != length) {
        bytes[i + offSet] = 0
        i++
    }
    }

}