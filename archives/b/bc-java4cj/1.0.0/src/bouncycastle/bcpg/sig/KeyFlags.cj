// KeyFlags.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.KeyFlags
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::util::Integers

class KeyFlags {

    static public func dataToFlags(data: Array<Int8>): Int64 {
    let flags: Int64 = 0, bytes = min(4, data.size)
    for (i in 0..bytes) {
        flags |= (data[i] & 0xFF) << (i * 8)
    }
    return flags
    }

    static public func flagsToData(flags: Int64): Array<Int8> {
    let bits: Int64 = Integers.bitLength(flags)
    let bytes: Int64 = (bits + 7) / 8
    let data: Array<Int8> = Array<Int8>(bytes)
    for (i in 0..bytes) {
        data[i] = (byte)(flags >> (i * 8))
    }
    return data
    }

    public func getFlags(): Int64 {
    return dataToFlags(data)
    }

}