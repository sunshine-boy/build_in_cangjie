// AsconHash256.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.AsconHash256
// 模块: bouncycastle::crypto::digests

use bouncycastle::util::Pack

class AsconHash256 {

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
    ialize */        p[-7269279749984954751L] = 5459383224871899602L, -5880230600644446182L, 4359436768738168243L, 1899470422303676269L
    }

}