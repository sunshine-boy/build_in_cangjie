// TrustSignature.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.TrustSignature
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags

class TrustSignature {

    static public func intToByteArray(v1: Int64, v2: Int64): Array<Int8> {
    let data: Array<Int8> = Array<Int8>(2)
    data[0] = (byte)v1
    data[1] = (byte)v2
    return data
    }

    static public func verifyData(data: Array<Int8>): Array<Int8> {
    if (data.size < 2)        {
            throw new IllegalArgumentException("Truncated trust signature subpacket") {
    }
    return data
    }

    public func getDepth(): Int64 {
    return data[0] & 0xff
    }

    public func getTrustAmount(): Int64 {
    return data[1] & 0xff
    }

}