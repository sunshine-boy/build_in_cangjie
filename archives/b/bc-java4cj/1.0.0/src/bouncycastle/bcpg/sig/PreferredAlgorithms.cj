// PreferredAlgorithms.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.PreferredAlgorithms
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket

class is {

    static public func intToByteArray(v: Array<Int64>): Array<Int8> {
    let data: Array<Int8> = Array<Int8>(v.size)
    var i = 0
    while (i != v.size) {
        data[i] = (byte)v[i]
        i++
    }
    return data
    }

    public func getPreferences(): Array<Int64> {
    let v: Array<Int64> = Array<Int64>(data.size)
    var i = 0
    while (i != v.size) {
        v[i] = data[i] & 0xff
        i++
    }
    return v
    }

}