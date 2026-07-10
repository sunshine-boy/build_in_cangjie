// SignatureCreationTime.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.SignatureCreationTime
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use std::collection

class SignatureCreationTime {

    static public func timeToBytes(date: Date): Array<Int8> {
    let t: Int64 = date.timestamp() / 1000
    return Utils.timeToBytes(t)
    }

    public func getTime(): Date {
    let time: Int64 = Utils.timeFromBytes(data)
    return Date(time * 1000)
    }

}