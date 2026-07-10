// KeyExpirationTime.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.KeyExpirationTime
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags

class KeyExpirationTime {

    static public func timeToBytes(t: Int64): Array<Int8> {
    return Utils.timeToBytes(t)
    }

    public func getTime(): Int64 {
    return Utils.timeFromBytes(data)
    }

}