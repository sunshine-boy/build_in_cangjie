// SignatureExpirationTime.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.SignatureExpirationTime
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags

class SignatureExpirationTime {

    static public func timeToBytes(t: Int64): Array<Int8> {
    return Utils.timeToBytes(t)
    }

    static public func verifyData(data: Array<Int8>): Array<Int8> {
    if (data.size != 4)        {
            throw new IllegalArgumentException("Malformed data length. Expected 4, got " + data.size) {
    }
    return data
    }

    public func getTime(): Int64 {
    return Utils.timeFromBytes(data)
    }

}