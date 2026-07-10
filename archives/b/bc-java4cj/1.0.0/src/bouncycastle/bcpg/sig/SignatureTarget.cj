// SignatureTarget.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.SignatureTarget
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::util::Arrays

class SignatureTarget {

    static public func verifyData(data: Array<Int8>): Array<Int8> {
    if (data.size < 2)        {
            throw new IllegalArgumentException("Truncated signature target subpacket") {
    }
    return data
    }

    public func getPublicKeyAlgorithm(): Int64 {
    return data[0] & 0xff
    }

    public func getHashAlgorithm(): Int64 {
    return data[1] & 0xff
    }

    public func getHashData(): Array<Int8> {
    return Arrays.copyOfRange(data, 2, data.size)
    }

}