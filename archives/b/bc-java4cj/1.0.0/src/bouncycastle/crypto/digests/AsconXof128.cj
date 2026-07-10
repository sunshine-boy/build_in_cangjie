// AsconXof128.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.AsconXof128
// 模块: bouncycastle::crypto::digests

use bouncycastle::util::Pack

class AsconXof128 {

    public func pad(i: Int64): Int64 {
    return 0x01L << (i << 3)
    }

    public func loadBytes(bytes: Array<final byte>, inOff: Int64): Int64 {
    return Pack.littleEndianToLong(bytes, inOff)
    }

    public func setBytes(w: Int64, bytes: Array<Int8>, inOff: Int64) {
    Pack.longToLittleEndian(w, bytes, inOff)
    }

    public func reset() {
    super.reset()
    // initialize
    ialize */        p[-2701369817892108309L] = -3711838248891385495L, -1778763697082575311L, 1072114354614917324L, -2282070310009238562L
    }

}